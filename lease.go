package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// clockSkewSeconds is the tolerance of the lease time checks.
const clockSkewSeconds = 600

// leasePayload is the JSON payload of a lease.
type leasePayload struct {
	V          int    `json:"v"`
	Kid        string `json:"kid"`
	LID        string `json:"lid"`
	Product    string `json:"product"`
	Plan       string `json:"plan"`
	Device     string `json:"device"`
	Priority   bool   `json:"priority"`
	MaxDevices int    `json:"max_devices"`
	Warn       string `json:"warn"`
	Iat        int64  `json:"iat"`
	Exp        int64  `json:"exp"`
}

// verifyLease verifies a lease of the form <b64url(payload)>.<b64url(sig)>.
//
// Steps: (1) Ed25519 signature with the public key of the lease's kid,
// (2) product and device equal the caller's, and, only when checkTime is set,
// (3) iat - 600 <= now < exp and (4) now is not 600 seconds or more before
// maxSeen (the largest time seen on this machine).
//
// The returned reason is ReasonOK or the Reason* constant of the violation.
// The payload is returned whenever the signature, product and device are
// good, so that callers can still describe an expired lease.
func verifyLease(keys map[string]ed25519.PublicKey, lease, product, device string, now, maxSeen int64, checkTime bool) (leasePayload, string) {
	var zero leasePayload
	if strings.Count(lease, ".") != 1 {
		return zero, ReasonInvalidLease
	}
	encPayload, encSig, _ := strings.Cut(lease, ".")
	payloadJSON, err := base64.RawURLEncoding.DecodeString(encPayload)
	if err != nil {
		return zero, ReasonInvalidLease
	}
	sig, err := base64.RawURLEncoding.DecodeString(encSig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return zero, ReasonInvalidLease
	}
	var p leasePayload
	if err := json.Unmarshal(payloadJSON, &p); err != nil || p.V != 1 {
		return zero, ReasonInvalidLease
	}
	key, ok := keys[p.Kid]
	if !ok || len(key) != ed25519.PublicKeySize {
		return zero, ReasonInvalidLease
	}
	if !ed25519.Verify(key, []byte(encPayload), sig) {
		return zero, ReasonInvalidLease
	}
	if p.Product != product || p.Device != device {
		return zero, ReasonInvalidLease
	}
	if !checkTime {
		return p, ReasonOK
	}
	// A clock behind the issue time or behind the largest time seen is a
	// rollback; both are judged before the expiry.
	if now < p.Iat-clockSkewSeconds || now < maxSeen-clockSkewSeconds {
		return p, ReasonClockRollback
	}
	if now >= p.Exp {
		return p, ReasonOfflineExpired
	}
	return p, ReasonOK
}
