package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const (
	testProduct  = "test-product"
	testDeviceID = "dev_TEST_0123456789abcdef"
	testKey      = "OUS-7K3QM-0ABCD-EFGHJ-KMNPQ"
	testKid      = "lic-test-1"
	testBase     = int64(1700000000)
)

// testSigner is a throwaway key pair made for one test.
type testSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestSigner(t *testing.T) testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{pub, priv}
}

// lease signs a lease with the layout of the service. mutate may edit the payload.
func (s testSigner) lease(t *testing.T, iat, exp int64, mutate func(*leasePayload)) string {
	t.Helper()
	p := leasePayload{V: 1, Kid: testKid, LID: "lic_TEST", Product: testProduct, Plan: "test-standard-monthly",
		Device: testDeviceID, MaxDevices: 3, Iat: iat, Exp: exp}
	if mutate != nil {
		mutate(&p)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	sig := ed25519.Sign(s.priv, []byte(enc))
	return enc + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  int64
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Unix(c.t, 0)
}

func (c *fakeClock) set(t int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// fakeServer is a scripted license service. handler gets the path and decoded body.
type fakeServer struct {
	*httptest.Server
	mu    sync.Mutex
	calls []string
}

func newFakeServer(t *testing.T, h func(path string, body map[string]any, w http.ResponseWriter, r *http.Request)) *fakeServer {
	t.Helper()
	fs := &fakeServer{}
	fs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		fs.mu.Lock()
		fs.calls = append(fs.calls, r.URL.Path)
		fs.mu.Unlock()
		h(r.URL.Path, body, w, r)
	}))
	t.Cleanup(fs.Close)
	return fs
}

func (f *fakeServer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, status int, code, reason string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "reason": reason, "message": "x"}})
}

// newTestClient builds a client with a fixed device ID, a temp store and the
// signer's key as the lease key.
func newTestClient(t *testing.T, baseURL string, s testSigner, clock *fakeClock, mod func(*Config)) *Client {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{
		Product:    testProduct,
		BaseURL:    baseURL,
		StorePath:  filepath.Join(dir, "sub", "license.json"),
		AppVersion: "1.0.0",
		PublicKeys: map[string]ed25519.PublicKey{testKid: s.pub},
		// AppVersion is set, so an update key is required (s.pub under updKid).
		UpdatePublicKeys: map[string]ed25519.PublicKey{updKid: s.pub},
		Now:              clock.Now,
	}
	if mod != nil {
		mod(&cfg)
	}
	c, err := newClient(cfg, deviceIDSource{
		protectedID: func(string) (string, error) { return testDeviceID, nil },
		configDir:   func() (string, error) { return dir, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustErrorAs[T error](t *testing.T, err error) T {
	t.Helper()
	var target T
	if !errors.As(err, &target) {
		t.Fatalf("error %v (%T) is not %T", err, err, target)
	}
	return target
}
