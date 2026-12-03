package license

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// licensee is the display information of the license holder. It is not signed.
type licensee struct {
	Type             string `json:"type"`
	OrganizationName string `json:"organization_name"`
}

// storeData is the local file (JSON, mode 0600). OS keychains are not used.
type storeData struct {
	LicenseKey string `json:"license_key"`
	// Lease is empty after the server said the license is inactive.
	Lease string `json:"lease,omitempty"`
	// MaxSeenUnix is the largest time seen on this machine (rollback guard).
	MaxSeenUnix int64    `json:"max_seen_unix"`
	Licensee    licensee `json:"licensee"`
	// InactiveReason is error.reason of the last 403 license_inactive. The key
	// is kept so that the license comes back after e.g. an unpaid invoice is paid.
	InactiveReason string `json:"inactive_reason,omitempty"`
}

// loadStore reads the store. A missing file is an empty store.
func loadStore(path string) (storeData, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return storeData{}, nil
	}
	if err != nil {
		return storeData{}, fmt.Errorf("license: read store: %w", err)
	}
	var d storeData
	if err := json.Unmarshal(raw, &d); err != nil {
		return storeData{}, fmt.Errorf("license: parse store: %w", err)
	}
	return d, nil
}

// saveStore writes the store atomically: a temporary file (0600) in the same
// directory, then rename.
func saveStore(path string, d storeData) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw)
}

// clearStore removes the store file; a missing file is fine.
func clearStore(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("license: remove store: %w", err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("license: create store directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".license-*.tmp")
	if err != nil {
		return fmt.Errorf("license: write store: %w", err)
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("license: write store: %w", err)
	}
	// CreateTemp already creates the file with 0600; keep it explicit.
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrInvalid) {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("license: write store: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("license: write store: %w", err)
	}
	return nil
}
