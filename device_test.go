package license

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func failingMachineID(string) (string, error) { return "", errors.New("no machine id") }

func TestDeviceIDFromMachineIDUsesSharedAppID(t *testing.T) {
	var gotApp string
	src := deviceIDSource{
		protectedID: func(app string) (string, error) { gotApp = app; return "hmac_0123456789abcdef", nil },
		configDir:   func() (string, error) { t.Error("config dir must not be touched"); return "", nil },
	}
	id, err := src.resolve()
	if err != nil || id != "hmac_0123456789abcdef" {
		t.Fatalf("id %q, err %v", id, err)
	}
	// The product name is not part of the app ID: all products share one device ID.
	if gotApp != "ousiass" {
		t.Fatalf("app ID = %q", gotApp)
	}
}

func TestDeviceIDFallbackIsRandomSharedAndPersistent(t *testing.T) {
	cfg := t.TempDir()
	src := deviceIDSource{protectedID: failingMachineID, configDir: func() (string, error) { return cfg, nil }}
	id1, err := src.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if !deviceIDPattern.MatchString(id1) {
		t.Fatalf("id %q does not match the API pattern", id1)
	}
	// The same file serves every product, now and later: never recreated.
	id2, err := src.resolve()
	if err != nil || id2 != id1 {
		t.Fatalf("second id %q (err %v), want %q", id2, err, id1)
	}
	path := filepath.Join(cfg, "ousiass", "device_id")
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
	// Two clients of different products on the same device get the same ID.
	s := newTestSigner(t)
	mk := func(product string) *Client {
		c, err := newClient(Config{Product: product, BaseURL: "https://x.test", StorePath: filepath.Join(cfg, product, "license.json"), PublicKeys: map[string]ed25519.PublicKey{testKid: s.pub}}, src)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if a, b := mk("nefos-video"), mk("nefos-spec"); a.deviceID != b.deviceID || a.deviceID != id1 {
		t.Fatalf("device IDs differ across products: %q %q", a.deviceID, b.deviceID)
	}
}

func TestDeviceIDFallbackKeepsExistingFile(t *testing.T) {
	cfg := t.TempDir()
	path := filepath.Join(cfg, "ousiass", "device_id")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("existing_id_0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := deviceIDSource{protectedID: failingMachineID, configDir: func() (string, error) { return cfg, nil }}
	if id, err := src.resolve(); err != nil || id != "existing_id_0123456789" {
		t.Fatalf("id %q, err %v", id, err)
	}
}

func TestDeviceIDFallbackDoesNotOverwriteMalformedFile(t *testing.T) {
	cfg := t.TempDir()
	path := filepath.Join(cfg, "ousiass", "device_id")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := deviceIDSource{protectedID: failingMachineID, configDir: func() (string, error) { return cfg, nil }}
	if _, err := src.resolve(); err == nil {
		t.Fatal("want error")
	}
	if b, _ := os.ReadFile(path); string(b) != "short" {
		t.Fatal("the file was overwritten")
	}
}

func TestDeviceIDRejectsUnusableMachineID(t *testing.T) {
	cfg := t.TempDir()
	// A machine ID that would be refused by the API (too short) falls back.
	src := deviceIDSource{protectedID: func(string) (string, error) { return "short", nil }, configDir: func() (string, error) { return cfg, nil }}
	id, err := src.resolve()
	if err != nil || id == "short" || !deviceIDPattern.MatchString(id) {
		t.Fatalf("id %q, err %v", id, err)
	}
}

func TestDeviceIDWithoutAnySource(t *testing.T) {
	src := deviceIDSource{protectedID: failingMachineID, configDir: func() (string, error) { return "", errors.New("no HOME") }}
	if _, err := src.resolve(); err == nil {
		t.Fatal("want error")
	}
}

func TestDeviceIDFallbackConcurrentCreationAgrees(t *testing.T) {
	cfg := t.TempDir()
	src := deviceIDSource{protectedID: failingMachineID, configDir: func() (string, error) { return cfg, nil }}
	const n = 16
	ids := make([]string, n)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := src.resolve()
			if err != nil {
				t.Error(err)
			}
			ids[i] = id
		}()
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] || id == "" {
			t.Fatalf("processes disagree on the device ID: %v", ids)
		}
	}
}
