package license

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// UpdateTrigger says why an update check runs.
type UpdateTrigger string

const (
	TriggerStartup  UpdateTrigger = "startup"  // at launch
	TriggerManual   UpdateTrigger = "manual"   // the user asked ("Check for updates")
	TriggerPeriodic UpdateTrigger = "periodic" // every 6 hours; scheduled by the product
)

// UpdateResult is the outcome reported with ReportUpdate.
type UpdateResult string

const (
	UpdateSkipped       UpdateResult = "skipped"        // the user declined
	UpdateVerifyFailed  UpdateResult = "verify_failed"  // size, sha256 or signature did not match
	UpdateInstalled     UpdateResult = "installed"      // swapped in and started in the new version
	UpdateInstallFailed UpdateResult = "install_failed" // swapping in failed
)

// Update describes a release file for this OS and architecture.
type Update struct {
	Version     string    `json:"version"`
	Tag         string    `json:"tag"`
	Notes       string    `json:"notes"`
	PublishedAt time.Time `json:"publishedAt"`
	Filename    string    `json:"filename"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	Signature   string    `json:"signature"`
	Kid         string    `json:"kid"`
}

// UpdateCheck is the result of CheckUpdate.
type UpdateCheck struct {
	Available bool `json:"available"`
	// Latest is nil unless Available.
	Latest *Update `json:"latest"`
}

const (
	maxReportDetailRunes  = 500
	updateSignaturePrefix = "ousiass-update/v1"
)

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type updateRequest struct {
	baseRequest
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

func (c *Client) updateBase(key string) updateRequest {
	return updateRequest{baseRequest: c.base(key), OS: runtime.GOOS, Arch: runtime.GOARCH}
}

// storedKey returns the stored license key. Update calls only read the store;
// they never change the lease or any stored state.
func (c *Client) storedKey() (string, error) {
	d, err := loadStore(c.storePath)
	if err != nil {
		return "", err
	}
	if d.LicenseKey == "" {
		return "", ErrNotActivated
	}
	return d.LicenseKey, nil
}

// CheckUpdate asks the server for a newer version for this OS and
// architecture. trigger is TriggerStartup, TriggerManual or TriggerPeriodic.
//
// If Config.AppVersion is not X.Y.Z the server is not called and Available is
// false. Even if the server says an update is available, Available is false
// unless Latest.Version is greater than AppVersion (rollback guard).
//
// Failures (network, 5xx, 429, 4xx) are returned as errors and change nothing:
// neither the lease nor any stored state. Treat them as "no update".
func (c *Client) CheckUpdate(ctx context.Context, trigger UpdateTrigger) (UpdateCheck, error) {
	switch trigger {
	case TriggerStartup, TriggerManual, TriggerPeriodic:
	default:
		return UpdateCheck{}, fmt.Errorf("license: invalid update trigger %q", trigger)
	}
	current, ok := parseVersion(c.appVersion)
	if !ok {
		return UpdateCheck{}, nil
	}
	key, err := c.storedKey()
	if err != nil {
		return UpdateCheck{}, err
	}
	req := struct {
		updateRequest
		CurrentVersion string `json:"current_version"`
		Trigger        string `json:"trigger"`
	}{c.updateBase(key), current.String(), string(trigger)}
	status, body, err := c.post(ctx, "/v1/updates/check", req)
	if err != nil {
		return UpdateCheck{}, fmt.Errorf("license: check update: %w", err)
	}
	if status != http.StatusOK {
		return UpdateCheck{}, mapError(status, body)
	}
	var resp struct {
		UpdateAvailable bool `json:"update_available"`
		Latest          *struct {
			Version     string `json:"version"`
			Tag         string `json:"tag"`
			Notes       string `json:"notes"`
			PublishedAt int64  `json:"published_at"`
			Filename    string `json:"filename"`
			Size        int64  `json:"size"`
			SHA256      string `json:"sha256"`
			Signature   string `json:"signature"`
			Kid         string `json:"kid"`
		} `json:"latest"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return UpdateCheck{}, fmt.Errorf("license: malformed update response: %w", err)
	}
	if !resp.UpdateAvailable || resp.Latest == nil {
		return UpdateCheck{}, nil
	}
	latest, ok := parseVersion(resp.Latest.Version)
	if !ok {
		return UpdateCheck{}, fmt.Errorf("license: malformed update response: version %q", resp.Latest.Version)
	}
	if !latest.greater(current) {
		return UpdateCheck{}, nil
	}
	l := resp.Latest
	u := &Update{
		Version:   l.Version,
		Tag:       l.Tag,
		Notes:     l.Notes,
		Filename:  l.Filename,
		Size:      l.Size,
		SHA256:    l.SHA256,
		Signature: l.Signature,
		Kid:       l.Kid,
	}
	if l.PublishedAt > 0 {
		u.PublishedAt = time.Unix(l.PublishedAt, 0).UTC()
	}
	return UpdateCheck{Available: true, Latest: u}, nil
}

// DownloadUpdate downloads u into dir and returns the path of the verified
// file, dir/<u.Filename>. It never touches the running executable; swapping it
// in and restarting are up to the product.
//
// Before anything is fetched it checks that u.Version is greater than
// AppVersion and that u.Filename is a plain file name. It then asks the server
// for the URL (/v1/updates/download); size, sha256, signature and kid of that
// answer are the ones checked, and must equal those of u. The file is streamed to a
// temporary file in dir while its SHA-256 is computed, and is renamed into
// place only if its size and hash are right and the Ed25519 signature
// verifies against an update key of Config.Product for the kid.
//
// If size, sha256 or signature do not match, no file is left behind, the
// error is ErrUpdateVerify and "verify_failed" is reported automatically.
// Other failures (network, a cut connection, HTTP errors) leave no file
// either and are not reported.
//
// The download itself ignores HTTPClient.Timeout; bound it with ctx.
// The result file has mode 0600.
func (c *Client) DownloadUpdate(ctx context.Context, u Update, dir string) (string, error) {
	current, ok := parseVersion(c.appVersion)
	if !ok {
		return "", errors.New("license: Config.AppVersion must be X.Y.Z to download an update")
	}
	target, ok := parseVersion(u.Version)
	if !ok {
		return "", fmt.Errorf("license: invalid update version %q", u.Version)
	}
	if !target.greater(current) {
		return "", fmt.Errorf("license: update %s is not newer than %s", target, current)
	}
	if err := checkUpdateFilename(u.Filename); err != nil {
		return "", err
	}
	if dir == "" {
		return "", errors.New("license: download directory is empty")
	}
	key, err := c.storedKey()
	if err != nil {
		return "", err
	}

	req := struct {
		updateRequest
		Version string `json:"version"`
	}{c.updateBase(key), target.String()}
	status, body, err := c.post(ctx, "/v1/updates/download", req)
	if err != nil {
		return "", fmt.Errorf("license: download update: %w", err)
	}
	if status != http.StatusOK {
		return "", mapError(status, body)
	}
	var dl struct {
		URL       string `json:"url"`
		Size      int64  `json:"size"`
		SHA256    string `json:"sha256"`
		Signature string `json:"signature"`
		Kid       string `json:"kid"`
	}
	if err := json.Unmarshal(body, &dl); err != nil {
		return "", fmt.Errorf("license: malformed download response: %w", err)
	}

	path, err := c.fetchVerified(ctx, u, target, dl.URL, dl.Size, dl.SHA256, dl.Signature, dl.Kid, dir)
	if errors.Is(err, ErrUpdateVerify) {
		// Best effort: the verification error is what the caller needs.
		// Report even if ctx is already done.
		_ = c.ReportUpdate(context.WithoutCancel(ctx), current.String(), target.String(), UpdateVerifyFailed, err.Error())
	}
	return path, err
}

// fetchVerified compares the download answer with u, checks its signature, then
// streams, verifies and renames the file. Mismatches are ErrUpdateVerify.
func (c *Client) fetchVerified(ctx context.Context, u Update, target version, fileURL string, size int64, sum, sig, kid, dir string) (string, error) {
	switch {
	case size != u.Size || sum != u.SHA256 || sig != u.Signature || kid != u.Kid:
		return "", fmt.Errorf("%w: download answer differs from the update check", ErrUpdateVerify)
	case size < 0:
		return "", fmt.Errorf("%w: negative size", ErrUpdateVerify)
	case !sha256HexPattern.MatchString(sum):
		return "", fmt.Errorf("%w: malformed sha256", ErrUpdateVerify)
	}
	if err := verifyUpdateSignature(c.updateKeys, kid, c.product, target.String(), runtime.GOOS, runtime.GOARCH, sum, sig); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpdateVerify, err)
	}

	parsed, err := url.Parse(fileURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", errors.New("license: malformed download URL")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("license: create download directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".update-*.tmp")
	if err != nil {
		return "", fmt.Errorf("license: create download file: %w", err)
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
	if err != nil {
		return "", fmt.Errorf("license: download update: %w", err)
	}
	resp, err := c.downloadHTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("license: download update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("license: download update: HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > size {
		return "", fmt.Errorf("%w: file is larger than the expected size", ErrUpdateVerify)
	}

	h := sha256.New()
	// One byte more than size, to notice a file that is too large.
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, size+1))
	if err != nil {
		return "", fmt.Errorf("license: download update: %w", err)
	}
	switch {
	case n > size:
		return "", fmt.Errorf("%w: file is larger than the expected size", ErrUpdateVerify)
	case n != size:
		return "", fmt.Errorf("%w: size %d, expected %d", ErrUpdateVerify, n, size)
	case hex.EncodeToString(h.Sum(nil)) != sum:
		return "", fmt.Errorf("%w: sha256 mismatch", ErrUpdateVerify)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("license: write update: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("license: write update: %w", err)
	}
	final := filepath.Join(dir, u.Filename)
	if err := os.Rename(tmp.Name(), final); err != nil {
		return "", fmt.Errorf("license: save update: %w", err)
	}
	done = true
	return final, nil
}

// checkUpdateFilename accepts only a plain file name: after filepath.Base it
// must be unchanged, and it must not be empty, "." or "..", contain a path
// separator of either kind, a drive or stream colon, or a NUL.
func checkUpdateFilename(name string) error {
	switch {
	case name == "" || name == "." || name == "..",
		strings.ContainsAny(name, "/\\:\x00"),
		filepath.Base(name) != name:
		return fmt.Errorf("license: unsafe update file name %q", name)
	}
	return nil
}

// updateSigningMessage is the signed byte string of an update: six lines
// joined by "\n", no trailing newline. version has no leading "v".
func updateSigningMessage(product, version, goos, goarch, sha256Hex string) []byte {
	return []byte(strings.Join([]string{updateSignaturePrefix, product, version, goos, goarch, sha256Hex}, "\n"))
}

// verifyUpdateSignature verifies sig (base64url, no padding) with the update
// key for kid. The key must belong to product: a kid of another product is
// never used.
func verifyUpdateSignature(keys map[string]updateKey, kid, product, version, goos, goarch, sha256Hex, sig string) error {
	k, ok := keys[kid]
	if !ok {
		return fmt.Errorf("unknown update key %q", kid)
	}
	if k.product != product {
		return fmt.Errorf("update key %q is not a key of product %q", kid, product)
	}
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("malformed signature")
	}
	if !ed25519.Verify(k.key, updateSigningMessage(product, version, goos, goarch, sha256Hex), raw) {
		return errors.New("signature mismatch")
	}
	return nil
}

// ReportUpdate tells the server what happened to an update: skipped (the user
// declined), verify_failed, installed (call it after starting in the new
// version, also for a result that could not be sent earlier) or
// install_failed. detail is cut to 500 characters. It does not change the
// stored license.
func (c *Client) ReportUpdate(ctx context.Context, from, to string, result UpdateResult, detail string) error {
	switch result {
	case UpdateSkipped, UpdateVerifyFailed, UpdateInstalled, UpdateInstallFailed:
	default:
		return fmt.Errorf("license: invalid update result %q", result)
	}
	if from == "" || to == "" {
		return errors.New("license: ReportUpdate needs from and to versions")
	}
	key, err := c.storedKey()
	if err != nil {
		return err
	}
	req := struct {
		baseRequest
		FromVersion string `json:"from_version"`
		ToVersion   string `json:"to_version"`
		Result      string `json:"result"`
		Detail      string `json:"detail,omitempty"`
	}{c.base(key), from, to, string(result), truncateRunes(detail, maxReportDetailRunes)}
	status, body, err := c.post(ctx, "/v1/updates/report", req)
	if err != nil {
		return fmt.Errorf("license: report update: %w", err)
	}
	if status != http.StatusOK {
		return mapError(status, body)
	}
	return nil
}
