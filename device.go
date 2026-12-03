package license

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/denisbrodbeck/machineid"
)

// deviceAppID is the application ID the machine ID is HMAC'ed with. The
// product name is deliberately not part of it: the same device has the same
// device_id in every product, so a key's device limit counts it once.
const deviceAppID = "ousiass"

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// deviceIDSource is where the device ID comes from; tests replace it.
type deviceIDSource struct {
	protectedID func(appID string) (string, error)
	configDir   func() (string, error)
}

func defaultDeviceIDSource() deviceIDSource {
	return deviceIDSource{protectedID: machineid.ProtectedID, configDir: os.UserConfigDir}
}

// resolve returns machineid.ProtectedID("ousiass"). Where that is not
// available it uses a random ID kept in one product-independent file
// (<user config dir>/ousiass/device_id, 0600), created once and never
// recreated. The raw machine ID is never returned.
func (s deviceIDSource) resolve() (string, error) {
	if id, err := s.protectedID(deviceAppID); err == nil && deviceIDPattern.MatchString(id) {
		return id, nil
	}
	dir, err := s.configDir()
	if err != nil {
		return "", fmt.Errorf("license: no device ID: machine ID unavailable and no user config directory: %w", err)
	}
	return loadOrCreateDeviceID(filepath.Join(dir, "ousiass", "device_id"))
}

func loadOrCreateDeviceID(path string) (string, error) {
	if id, err := readDeviceID(path); !errors.Is(err, os.ErrNotExist) {
		return id, err
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("license: generate device ID: %w", err)
	}
	id := hex.EncodeToString(buf[:])
	if err := createFileExclusive(path, []byte(id+"\n")); err != nil {
		if errors.Is(err, os.ErrExist) {
			// Another product created it first; use that one.
			return readDeviceID(path)
		}
		return "", fmt.Errorf("license: save device ID: %w", err)
	}
	return id, nil
}

func readDeviceID(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		return "", fmt.Errorf("license: read device ID: %w", err)
	}
	id := strings.TrimSpace(string(raw))
	if !deviceIDPattern.MatchString(id) {
		return "", fmt.Errorf("license: device ID file %s is malformed; remove it to create a new one", path)
	}
	return id, nil
}

// createFileExclusive creates path with 0600 and the complete content, or
// fails with os.ErrExist if it already exists. A temporary file is hard-linked
// into place so that a concurrent reader never sees a half-written file.
func createFileExclusive(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".device_id-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Link(tmp.Name(), path)
}
