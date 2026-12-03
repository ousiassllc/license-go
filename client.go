package license

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// grantResponse is the 200 answer of activate / validate.
type grantResponse struct {
	Valid    bool   `json:"valid"`
	Lease    string `json:"lease"`
	Licensee struct {
		Type             string  `json:"type"`
		OrganizationName *string `json:"organization_name"`
	} `json:"licensee"`
}

func parseGrant(body []byte) (grantResponse, error) {
	var g grantResponse
	if err := json.Unmarshal(body, &g); err != nil {
		return g, fmt.Errorf("license: malformed response: %w", err)
	}
	if !g.Valid || g.Lease == "" {
		return g, errors.New("license: malformed response: no valid lease")
	}
	return g, nil
}

// normalizeKey returns the canonical form OUS-XXXXX-XXXXX-XXXXX-XXXXX of a key
// typed by a user (case, hyphens and spaces are ignored), or false if it is
// not a well-formed key.
func normalizeKey(key string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(key) {
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	s := b.String()
	const prefix = "OUS"
	if len(s) != len(prefix)+20 || !strings.HasPrefix(s, prefix) {
		return "", false
	}
	body := s[len(prefix):]
	// Crockford Base32: 0-9 A-Z without I, L, O, U.
	for _, ch := range []byte(body) {
		ok := ch >= '0' && ch <= '9' || ch >= 'A' && ch <= 'Z' && !strings.ContainsRune("ILOU", rune(ch))
		if !ok {
			return "", false
		}
	}
	return prefix + "-" + body[0:5] + "-" + body[5:10] + "-" + body[10:15] + "-" + body[15:20], true
}

// Activate registers this device for key and stores the key and the lease. It
// needs the network. On failure the stored license is left as it was.
//
// Errors: ErrInvalidKey, *InactiveError (errors.Is ErrInactive),
// *DeviceLimitError (with the registered devices), *APIError, or a network error.
func (c *Client) Activate(ctx context.Context, key string) (State, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	canonical, ok := normalizeKey(key)
	if !ok {
		return c.State(), ErrInvalidKey
	}
	status, body, err := c.post(ctx, "/v1/licenses/activate", activateRequest{c.base(canonical), c.label})
	if err != nil {
		return c.State(), fmt.Errorf("license: activate: %w", err)
	}
	if status != http.StatusOK {
		return c.State(), mapError(status, body)
	}
	grant, err := parseGrant(body)
	if err != nil {
		return c.State(), err
	}
	// A broken store is replaced; its max seen time is not trusted anyway.
	d, _ := loadStore(c.storePath)
	d.LicenseKey = canonical
	return c.acceptGrant(d, grant)
}

// acceptGrant verifies and stores a lease fresh from the server. Time checks
// are skipped (a wrong user clock must not reject a lease the server just
// issued); the signature, product and device are still verified.
func (c *Client) acceptGrant(d storeData, g grantResponse) (State, error) {
	now := c.now().Unix()
	if _, reason := verifyLease(c.leaseKeys, g.Lease, c.product, c.deviceID, now, 0, false); reason != ReasonOK {
		return c.invalidState(d, reason), errors.New("license: the lease from the server failed verification")
	}
	d.Lease = g.Lease
	d.InactiveReason = ""
	d.Licensee = licensee{Type: g.Licensee.Type}
	if g.Licensee.OrganizationName != nil {
		d.Licensee.OrganizationName = *g.Licensee.OrganizationName
	}
	d.MaxSeenUnix = max(d.MaxSeenUnix, now)
	if err := saveStore(c.storePath, d); err != nil {
		return c.State(), err
	}
	return c.evaluate(d, now, false), nil
}

// Check asks the server (validate) and refreshes the stored lease. Call it at
// startup and then every 24 hours.
//
//   - 200: the lease is verified and stored.
//   - 403 license_inactive: the lease is deleted (the key is kept, so the
//     license comes back when e.g. an unpaid invoice is paid), the state is
//     "inactive".
//   - 404 license_not_found / device_not_activated and 403 product_mismatch:
//     the stored license is deleted, the state is "not_activated" (the last
//     one also returns ErrInvalidKey).
//   - network failure, 5xx, 429: the stored lease is verified; if it is good
//     the state is valid with Offline set.
//
// Without a stored key it does not call the server. An error is returned only
// for answers that are a bug of the caller (400 and the like) or a failing
// store; the State is always filled.
func (c *Client) Check(ctx context.Context) (State, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	d, err := loadStore(c.storePath)
	if err != nil {
		return State{Reason: ReasonInvalidLease}, err
	}
	if d.LicenseKey == "" {
		return State{Reason: ReasonNotActivated}, nil
	}

	status, body, err := c.post(ctx, "/v1/licenses/validate", c.base(d.LicenseKey))
	if err != nil {
		return c.offline(d), nil
	}
	e := parseAPIError(body)
	switch {
	case status == http.StatusOK:
		grant, err := parseGrant(body)
		if err != nil {
			// Not an answer of the service (a captive portal, say).
			return c.offline(d), nil
		}
		return c.acceptGrant(d, grant)
	case status == http.StatusForbidden && e.Code == codeLicenseInactive:
		d.Lease = ""
		d.InactiveReason = e.Reason
		if d.InactiveReason == "" {
			d.InactiveReason = "unknown"
		}
		err := saveStore(c.storePath, d)
		return c.evaluate(d, c.now().Unix(), false), err
	case status == http.StatusForbidden && e.Code == codeProductMismatch,
		status == http.StatusNotFound && (e.Code == codeLicenseNotFound || e.Code == codeDeviceNotActivated):
		// The server does not know this key (for this product) or device: the
		// stored license is of no use. Activate again.
		err := clearStore(c.storePath)
		if err == nil && e.Code == codeProductMismatch {
			err = ErrInvalidKey
		}
		return State{Reason: ReasonNotActivated}, err
	case offlineClass(status):
		return c.offline(d), nil
	}
	// 400, an unrecognized 403/404 and the like: the lease is kept.
	return c.offline(d), &APIError{Status: status, Code: e.Code, Message: e.Message}
}

// offline judges the stored license without the server.
func (c *Client) offline(d storeData) State {
	now := c.now().Unix()
	st := c.evaluate(d, now, true)
	if st.Valid && now > d.MaxSeenUnix {
		// Best effort: failing to move the rollback guard forward must not
		// invalidate a good lease.
		d.MaxSeenUnix = now
		_ = saveStore(c.storePath, d)
	}
	return st
}

// State judges the stored license without any communication. A valid state is
// reported with Offline set, because the server was not asked.
func (c *Client) State() State {
	d, err := loadStore(c.storePath)
	if err != nil {
		return State{Reason: ReasonInvalidLease}
	}
	return c.evaluate(d, c.now().Unix(), true)
}

// evaluate judges stored data at now.
func (c *Client) evaluate(d storeData, now int64, offline bool) State {
	if d.LicenseKey == "" {
		return State{Reason: ReasonNotActivated}
	}
	if d.Lease == "" {
		if d.InactiveReason != "" {
			st := c.baseState(d)
			st.Reason = ReasonInactive
			st.InactiveReason = d.InactiveReason
			return st
		}
		return State{Reason: ReasonNotActivated}
	}
	p, reason := verifyLease(c.leaseKeys, d.Lease, c.product, c.deviceID, now, d.MaxSeenUnix, true)
	st := c.baseState(d)
	st.Reason = reason
	if reason == ReasonInvalidLease {
		return st
	}
	st.Plan = p.Plan
	st.PrioritySupport = p.Priority
	st.MaxDevices = p.MaxDevices
	st.LeaseExpiresAt = time.Unix(p.Exp, 0).UTC()
	st.Warning = p.Warn
	if reason == ReasonOK {
		st.Valid = true
		st.Offline = offline
	}
	return st
}

func (c *Client) baseState(d storeData) State {
	return State{
		MaskedKey:        maskKey(d.LicenseKey),
		LicenseeType:     d.Licensee.Type,
		OrganizationName: d.Licensee.OrganizationName,
	}
}

func (c *Client) invalidState(d storeData, reason string) State {
	st := c.baseState(d)
	st.Reason = reason
	return st
}

// Deactivate unregisters this device on the server and deletes the stored
// license. If the server cannot be reached the stored license is kept so that
// the call can be repeated. A key the server no longer knows, or a device it
// no longer has, counts as done.
func (c *Client) Deactivate(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	d, err := loadStore(c.storePath)
	if err != nil {
		return err
	}
	if d.LicenseKey == "" {
		return ErrNotActivated
	}
	status, body, err := c.post(ctx, "/v1/licenses/deactivate", c.base(d.LicenseKey))
	if err != nil {
		return fmt.Errorf("license: deactivate: %w", err)
	}
	switch {
	case status == http.StatusOK:
	case status == http.StatusNotFound && isCode(body, codeLicenseNotFound, codeDeviceNotActivated):
	default:
		return mapError(status, body)
	}
	return clearStore(c.storePath)
}

// DeactivateDevice unregisters another device of key, typically after
// Activate returned a *DeviceLimitError. The stored license is not touched.
func (c *Client) DeactivateDevice(ctx context.Context, key, deviceID string) error {
	canonical, ok := normalizeKey(key)
	if !ok {
		return ErrInvalidKey
	}
	if !deviceIDPattern.MatchString(deviceID) {
		return errors.New("license: invalid device ID")
	}
	req := c.base(canonical)
	req.DeviceID = deviceID
	status, body, err := c.post(ctx, "/v1/licenses/deactivate", req)
	if err != nil {
		return fmt.Errorf("license: deactivate device: %w", err)
	}
	if status != http.StatusOK {
		return mapError(status, body)
	}
	return nil
}

func isCode(body []byte, codes ...string) bool {
	got := parseAPIError(body).Code
	for _, c := range codes {
		if got == c {
			return true
		}
	}
	return false
}
