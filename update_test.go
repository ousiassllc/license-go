package license

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

const updKid = "upd-test-product-2026-1"

func signUpdate(s testSigner, product, version, goos, goarch, sum string) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.priv, updateSigningMessage(product, version, goos, goarch, sum)))
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestUpdateSigningMessageFormat(t *testing.T) {
	// Pinned to docs/api/endpoints.md "更新ファイルの署名": six lines, "\n", no trailing newline.
	got := string(updateSigningMessage("test-product", "1.2.3", "windows", "amd64", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"))
	want := "ousiass-update/v1\ntest-product\n1.2.3\nwindows\namd64\n9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	if got != want {
		t.Fatalf("message = %q", got)
	}
}

func TestVerifyUpdateSignature(t *testing.T) {
	s := newTestSigner(t)
	other := newTestSigner(t)
	sum := sha256Hex([]byte("file"))
	keys := map[string]updateKey{
		updKid:               {product: testProduct, key: s.pub},
		"upd-other-1":        {product: "other-product", key: s.pub}, // same key, other product
		"upd-test-product-2": {product: testProduct, key: other.pub},
	}
	sig := signUpdate(s, testProduct, "1.2.3", "windows", "amd64", sum)
	if err := verifyUpdateSignature(keys, updKid, testProduct, "1.2.3", "windows", "amd64", sum, sig); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func() error{
		"another version": func() error {
			return verifyUpdateSignature(keys, updKid, testProduct, "1.2.4", "windows", "amd64", sum, sig)
		},
		"another os": func() error {
			return verifyUpdateSignature(keys, updKid, testProduct, "1.2.3", "linux", "amd64", sum, sig)
		},
		"another arch": func() error {
			return verifyUpdateSignature(keys, updKid, testProduct, "1.2.3", "windows", "arm64", sum, sig)
		},
		"another file": func() error {
			return verifyUpdateSignature(keys, updKid, testProduct, "1.2.3", "windows", "amd64", sha256Hex([]byte("x")), sig)
		},
		"another product": func() error {
			return verifyUpdateSignature(keys, updKid, "other-product", "1.2.3", "windows", "amd64", sum, sig)
		},
		"kid of another product (same key)": func() error {
			return verifyUpdateSignature(keys, "upd-other-1", testProduct, "1.2.3", "windows", "amd64", sum, signUpdate(s, testProduct, "1.2.3", "windows", "amd64", sum))
		},
		"another key under the kid": func() error {
			return verifyUpdateSignature(keys, "upd-test-product-2", testProduct, "1.2.3", "windows", "amd64", sum, sig)
		},
		"unknown kid": func() error {
			return verifyUpdateSignature(keys, "nope", testProduct, "1.2.3", "windows", "amd64", sum, sig)
		},
		"padded base64": func() error {
			return verifyUpdateSignature(keys, updKid, testProduct, "1.2.3", "windows", "amd64", sum, sig+"==")
		},
		"short": func() error {
			return verifyUpdateSignature(keys, updKid, testProduct, "1.2.3", "windows", "amd64", sum, sig[:20])
		},
		"empty": func() error {
			return verifyUpdateSignature(keys, updKid, testProduct, "1.2.3", "windows", "amd64", sum, "")
		},
	}
	for name, f := range bad {
		if err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUpdateKeysAreSeparateFromLeaseKeys(t *testing.T) {
	s := newTestSigner(t)
	// Config.UpdatePublicKeys belong to Config.Product; lease keys are not update keys.
	c := newTestClient(t, "https://x.test", s, &fakeClock{t: testBase}, func(c *Config) {
		c.UpdatePublicKeys = map[string]ed25519.PublicKey{updKid: s.pub}
	})
	if k, ok := c.updateKeys[updKid]; !ok || k.product != testProduct {
		t.Fatalf("updateKeys = %+v", c.updateKeys)
	}
	if _, ok := c.updateKeys[testKid]; ok {
		t.Fatal("a lease key is usable as an update key")
	}
	// Update keys are never embedded: the embedded table holds lease keys only.
	if len(leaseKeyTable) != 1 {
		t.Fatalf("leaseKeyTable = %v, want only the production lease key", leaseKeyTable)
	}
}

func TestNewFailsWithoutLeaseKeys(t *testing.T) {
	// An explicit empty Config.PublicKeys replaces the embedded keys.
	_, err := New(Config{Product: testProduct, BaseURL: "https://x.test", StorePath: filepath.Join(t.TempDir(), "l.json"), PublicKeys: map[string]ed25519.PublicKey{}})
	if err == nil || !strings.Contains(err.Error(), "PublicKeys") {
		t.Fatalf("err = %v", err)
	}
}

func TestNewFailsWithoutUpdateKeysWhenUpdatesAreUsed(t *testing.T) {
	s := newTestSigner(t)
	ids := deviceIDSource{
		protectedID: func(string) (string, error) { return testDeviceID, nil },
		configDir:   func() (string, error) { return t.TempDir(), nil },
	}
	base := Config{Product: testProduct, BaseURL: "https://x.test", PublicKeys: map[string]ed25519.PublicKey{testKid: s.pub}}

	// AppVersion is X.Y.Z (updates are used) but no update key: every update
	// would fail verification after the download, so New refuses the config.
	for name, keys := range map[string]map[string]ed25519.PublicKey{"nil": nil, "empty": {}} {
		for _, v := range []string{"1.0.0", "v1.0.0"} {
			t.Run(name+"/"+v, func(t *testing.T) {
				cfg := base
				cfg.AppVersion = v
				cfg.UpdatePublicKeys = keys
				_, err := newClient(cfg, ids)
				if err == nil || !strings.Contains(err.Error(), "UpdatePublicKeys") {
					t.Fatalf("err = %v", err)
				}
			})
		}
	}

	// AppVersion not X.Y.Z (empty, a dev build): CheckUpdate never calls the
	// server, so updates are off and no update key is needed.
	for _, v := range []string{"", "dev", "(devel)", "1.2"} {
		cfg := base
		cfg.AppVersion = v
		if _, err := newClient(cfg, ids); err != nil {
			t.Fatalf("AppVersion %q, no update key: %v", v, err)
		}
	}
	// With AppVersion and one update key, New succeeds.
	cfg := base
	cfg.AppVersion = "1.0.0"
	cfg.UpdatePublicKeys = map[string]ed25519.PublicKey{updKid: s.pub}
	if _, err := newClient(cfg, ids); err != nil {
		t.Fatalf("with an update key: %v", err)
	}
}

// updateEnv is a client that has a stored license plus a server for updates.
type updateEnv struct {
	c      *Client
	s      testSigner
	srv    *fakeServer
	mu     sync.Mutex
	last   map[string]map[string]any // path -> last body
	file   []byte
	update Update
	// overrides
	dlStatus   int
	fileStatus int
	fileBody   func() []byte
	dlMutate   func(m map[string]any)
	reports    []map[string]any
}

func newUpdateEnv(t *testing.T, appVersion string) *updateEnv {
	t.Helper()
	s := newTestSigner(t)
	e := &updateEnv{s: s, last: map[string]map[string]any{}, file: []byte("binary-content-of-the-new-version")}
	sum := sha256Hex(e.file)
	e.update = Update{
		Version: "1.2.3", Tag: "v1.2.3", Notes: "notes", Filename: "app-1.2.3.zip", Size: int64(len(e.file)), SHA256: sum,
		Signature: signUpdate(s, testProduct, "1.2.3", runtime.GOOS, runtime.GOARCH, sum), Kid: updKid,
	}
	e.srv = newFakeServer(t, func(path string, body map[string]any, w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.last[path] = body
		if path == "/v1/updates/report" {
			e.reports = append(e.reports, body)
		}
		e.mu.Unlock()
		switch path {
		case "/v1/updates/check":
			writeJSON(w, 200, map[string]any{"update_available": true, "latest": map[string]any{
				"version": e.update.Version, "tag": e.update.Tag, "notes": e.update.Notes, "published_at": 1700000000,
				"os": runtime.GOOS, "arch": runtime.GOARCH, "filename": e.update.Filename, "size": e.update.Size,
				"sha256": e.update.SHA256, "signature": e.update.Signature, "kid": e.update.Kid,
			}})
		case "/v1/updates/download":
			if e.dlStatus != 0 {
				apiErr(w, e.dlStatus, "release_not_found", "")
				return
			}
			m := map[string]any{"url": e.srv.URL + "/files/app", "size": e.update.Size, "sha256": e.update.SHA256, "signature": e.update.Signature, "kid": e.update.Kid, "expires_at": 1}
			if e.dlMutate != nil {
				e.dlMutate(m)
			}
			writeJSON(w, 200, m)
		case "/v1/updates/report":
			writeJSON(w, 200, map[string]any{"recorded": true})
		case "/files/app":
			if e.fileStatus != 0 {
				w.WriteHeader(e.fileStatus)
				return
			}
			b := e.file
			if e.fileBody != nil {
				b = e.fileBody()
			}
			_, _ = w.Write(b)
		default:
			t.Errorf("unexpected path %s", path)
		}
	})
	e.c = newTestClient(t, e.srv.URL, s, &fakeClock{t: testBase}, func(c *Config) {
		c.AppVersion = appVersion
		c.UpdatePublicKeys = map[string]ed25519.PublicKey{updKid: s.pub}
	})
	seed(t, e.c, s)
	return e
}

func (e *updateEnv) reported(t *testing.T) []map[string]any {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]map[string]any(nil), e.reports...)
}

func TestCheckUpdate(t *testing.T) {
	e := newUpdateEnv(t, "v1.0.0")
	before, _ := os.ReadFile(e.c.storePath)
	got, err := e.c.CheckUpdate(context.Background(), TriggerManual)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Available || got.Latest == nil || got.Latest.Version != "1.2.3" || got.Latest.Filename != "app-1.2.3.zip" ||
		got.Latest.Size != e.update.Size || got.Latest.Kid != updKid || got.Latest.PublishedAt.Unix() != 1700000000 || got.Latest.Notes != "notes" {
		t.Fatalf("got = %+v / %+v", got, got.Latest)
	}
	b := e.last["/v1/updates/check"]
	if b["license_key"] != testKey || b["product"] != testProduct || b["device_id"] != testDeviceID || b["os"] != runtime.GOOS ||
		b["arch"] != runtime.GOARCH || b["current_version"] != "1.0.0" || b["trigger"] != "manual" {
		t.Fatalf("body = %v", b)
	}
	if after, _ := os.ReadFile(e.c.storePath); string(after) != string(before) {
		t.Fatal("CheckUpdate changed the stored license")
	}
	for _, tr := range []UpdateTrigger{TriggerStartup, TriggerPeriodic} {
		if _, err := e.c.CheckUpdate(context.Background(), tr); err != nil || e.last["/v1/updates/check"]["trigger"] != string(tr) {
			t.Fatalf("trigger %s: %v", tr, err)
		}
	}
}

func TestCheckUpdateRejectsUnknownTrigger(t *testing.T) {
	e := newUpdateEnv(t, "1.0.0")
	if _, err := e.c.CheckUpdate(context.Background(), "hourly"); err == nil {
		t.Fatal("want error")
	}
	if e.srv.callCount() != 0 {
		t.Fatal("the server was called")
	}
}

func TestCheckUpdateWithNonSemverAppVersionDoesNotCallServer(t *testing.T) {
	for _, v := range []string{"", "dev", "1.2.3-rc1", "1.2", "(devel)"} {
		e := newUpdateEnv(t, v)
		got, err := e.c.CheckUpdate(context.Background(), TriggerStartup)
		if err != nil || got.Available || got.Latest != nil || e.srv.callCount() != 0 {
			t.Fatalf("AppVersion %q: %+v, %v, %d calls", v, got, err, e.srv.callCount())
		}
	}
}

func TestCheckUpdateDoesNotTrustServerAvailableFlag(t *testing.T) {
	for _, tt := range []struct{ app, latest string }{{"1.2.3", "1.2.3"}, {"1.10.0", "1.9.0"}, {"2.0.0", "1.99.0"}} {
		e := newUpdateEnv(t, tt.app)
		e.update.Version = tt.latest
		got, err := e.c.CheckUpdate(context.Background(), TriggerStartup)
		if err != nil || got.Available || got.Latest != nil {
			t.Errorf("app %s, server latest %s: %+v, %v", tt.app, tt.latest, got, err)
		}
	}
	// A numeric, not textual, comparison: 1.10.0 is newer than 1.9.0.
	e := newUpdateEnv(t, "1.9.0")
	e.update.Version = "1.10.0"
	if got, err := e.c.CheckUpdate(context.Background(), TriggerStartup); err != nil || !got.Available {
		t.Fatalf("1.10.0 > 1.9.0 not recognized: %+v, %v", got, err)
	}
}

func TestCheckUpdateErrorsChangeNothing(t *testing.T) {
	s := newTestSigner(t)
	for name, status := range map[string]int{"500": 500, "429": 429, "400": 400, "403": 403, "404": 404} {
		t.Run(name, func(t *testing.T) {
			srv := newFakeServer(t, func(_ string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
				apiErr(w, status, "license_inactive", "canceled")
			})
			c := newTestClient(t, srv.URL, s, &fakeClock{t: testBase}, func(c *Config) { c.AppVersion = "1.0.0" })
			seed(t, c, s)
			before, _ := os.ReadFile(c.storePath)
			if got, err := c.CheckUpdate(context.Background(), TriggerPeriodic); err == nil || got.Available {
				t.Fatalf("got %+v, err %v", got, err)
			}
			if after, _ := os.ReadFile(c.storePath); string(after) != string(before) {
				t.Fatal("a failed update check changed the stored lease")
			}
			if st := c.State(); !st.Valid {
				t.Fatalf("the license must stay valid: %+v", st)
			}
		})
	}
	t.Run("network failure", func(t *testing.T) {
		srv := newFakeServer(t, func(string, map[string]any, http.ResponseWriter, *http.Request) {})
		c := newTestClient(t, srv.URL, s, &fakeClock{t: testBase}, func(c *Config) { c.AppVersion = "1.0.0" })
		seed(t, c, s)
		srv.Close()
		if _, err := c.CheckUpdate(context.Background(), TriggerStartup); err == nil {
			t.Fatal("want error")
		}
		if st := c.State(); !st.Valid {
			t.Fatalf("state = %+v", st)
		}
	})
}

func TestCheckUpdateWithoutLicense(t *testing.T) {
	s := newTestSigner(t)
	srv := newFakeServer(t, func(string, map[string]any, http.ResponseWriter, *http.Request) { t.Error("called") })
	c := newTestClient(t, srv.URL, s, &fakeClock{t: testBase}, func(c *Config) { c.AppVersion = "1.0.0" })
	if _, err := c.CheckUpdate(context.Background(), TriggerStartup); !errors.Is(err, ErrNotActivated) {
		t.Fatalf("err = %v", err)
	}
}

func noTempFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("directory has %v, want %v", got, want)
	}
}

func TestDownloadUpdateSuccess(t *testing.T) {
	e := newUpdateEnv(t, "1.0.0")
	dir := filepath.Join(t.TempDir(), "downloads")
	path, err := e.c.DownloadUpdate(context.Background(), e.update, dir)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "app-1.2.3.zip") {
		t.Fatalf("path = %q", path)
	}
	if b, _ := os.ReadFile(path); string(b) != string(e.file) {
		t.Fatal("content differs")
	}
	noTempFiles(t, dir, "app-1.2.3.zip")
	b := e.last["/v1/updates/download"]
	if b["version"] != "1.2.3" || b["os"] != runtime.GOOS || b["arch"] != runtime.GOARCH || b["license_key"] != testKey || b["device_id"] != testDeviceID {
		t.Fatalf("download body = %v", b)
	}
	if len(e.reported(t)) != 0 {
		t.Fatal("a successful download must not report anything")
	}
}

func TestDownloadUpdateVerificationFailures(t *testing.T) {
	long := []byte("binary-content-of-the-new-version-and-then-some-more-bytes")
	tests := []struct {
		name  string
		setup func(e *updateEnv)
	}{
		{"file shorter than size", func(e *updateEnv) { e.fileBody = func() []byte { return e.file[:5] } }},
		{"file longer than size", func(e *updateEnv) { e.fileBody = func() []byte { return long } }},
		{"same size, other content (sha256)", func(e *updateEnv) {
			e.fileBody = func() []byte { b := append([]byte(nil), e.file...); b[0] ^= 1; return b }
		}},
		{"signature of another file", func(e *updateEnv) {
			e.update.Signature = signUpdate(e.s, testProduct, "1.2.3", runtime.GOOS, runtime.GOARCH, sha256Hex([]byte("another")))
		}},
		{"signature of an old version (replay)", func(e *updateEnv) {
			e.update.Signature = signUpdate(e.s, testProduct, "1.0.1", runtime.GOOS, runtime.GOARCH, e.update.SHA256)
		}},
		{"signature for another OS", func(e *updateEnv) {
			e.update.Signature = signUpdate(e.s, testProduct, "1.2.3", "plan9", runtime.GOARCH, e.update.SHA256)
		}},
		{"signature of another product", func(e *updateEnv) {
			e.update.Signature = signUpdate(e.s, "other-product", "1.2.3", runtime.GOOS, runtime.GOARCH, e.update.SHA256)
		}},
		{"signed by another key", func(e *updateEnv) {
			e.update.Signature = signUpdate(newTestSigner(t), testProduct, "1.2.3", runtime.GOOS, runtime.GOARCH, e.update.SHA256)
		}},
		{"unknown kid", func(e *updateEnv) { e.update.Kid = "upd-nope-1" }},
		{"kid of another product", func(e *updateEnv) {
			e.c.updateKeys["upd-other-1"] = updateKey{product: "other-product", key: e.s.pub}
			e.update.Kid = "upd-other-1"
		}},
		{"download answer differs from the check (sha256)", func(e *updateEnv) {
			e.dlMutate = func(m map[string]any) { m["sha256"] = sha256Hex([]byte("x")) }
		}},
		{"download answer differs from the check (size)", func(e *updateEnv) {
			e.dlMutate = func(m map[string]any) { m["size"] = e.update.Size + 1 }
		}},
		{"download answer differs from the check (signature)", func(e *updateEnv) {
			e.dlMutate = func(m map[string]any) {
				m["signature"] = signUpdate(e.s, testProduct, "1.2.3", runtime.GOOS, runtime.GOARCH, "0")
			}
		}},
		{"malformed sha256", func(e *updateEnv) {
			e.update.SHA256 = strings.ToUpper(e.update.SHA256)
			e.update.Signature = signUpdate(e.s, testProduct, "1.2.3", runtime.GOOS, runtime.GOARCH, e.update.SHA256)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newUpdateEnv(t, "1.0.0")
			tt.setup(e)
			dir := t.TempDir()
			// An older file of the same name must survive a failed download.
			if err := os.WriteFile(filepath.Join(dir, "app-1.2.3.zip"), []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			path, err := e.c.DownloadUpdate(context.Background(), e.update, dir)
			if !errors.Is(err, ErrUpdateVerify) || path != "" {
				t.Fatalf("path %q, err %v", path, err)
			}
			noTempFiles(t, dir, "app-1.2.3.zip")
			if b, _ := os.ReadFile(filepath.Join(dir, "app-1.2.3.zip")); string(b) != "old" {
				t.Fatal("the existing file was replaced by an unverified one")
			}
			reports := e.reported(t)
			if len(reports) != 1 || reports[0]["result"] != "verify_failed" || reports[0]["from_version"] != "1.0.0" ||
				reports[0]["to_version"] != "1.2.3" || reports[0]["product"] != testProduct {
				t.Fatalf("reports = %v", reports)
			}
		})
	}
}

func TestDownloadUpdateOversizedFileStopsEarly(t *testing.T) {
	e := newUpdateEnv(t, "1.0.0")
	e.update.Size = 10
	e.update.SHA256 = sha256Hex(e.file[:10])
	e.update.Signature = signUpdate(e.s, testProduct, "1.2.3", runtime.GOOS, runtime.GOARCH, e.update.SHA256)
	// A body that would never end: the reader must not consume it all.
	huge := make([]byte, 64<<20)
	e.fileBody = func() []byte { return huge }
	dir := t.TempDir()
	if _, err := e.c.DownloadUpdate(context.Background(), e.update, dir); !errors.Is(err, ErrUpdateVerify) {
		t.Fatalf("err = %v", err)
	}
	noTempFiles(t, dir)
}

func TestDownloadUpdateRefusesUnsafeInputBeforeAnyRequest(t *testing.T) {
	names := []string{"", ".", "..", "../evil", "a/b", `a\b`, "/etc/passwd", `C:\x`, "C:x", "a\x00b", "dir/", "..\\x"}
	for _, name := range names {
		t.Run("filename "+name, func(t *testing.T) {
			e := newUpdateEnv(t, "1.0.0")
			e.update.Filename = name
			dir := t.TempDir()
			if _, err := e.c.DownloadUpdate(context.Background(), e.update, dir); err == nil {
				t.Fatal("unsafe file name accepted")
			}
			if e.srv.callCount() != 0 {
				t.Fatal("the server was called")
			}
			noTempFiles(t, dir)
		})
	}
	for _, v := range []string{"1.0.0", "0.9.9", "1.0.0-rc1", "dev", ""} {
		t.Run("version "+v, func(t *testing.T) {
			e := newUpdateEnv(t, "1.0.0")
			e.update.Version = v
			if _, err := e.c.DownloadUpdate(context.Background(), e.update, t.TempDir()); err == nil {
				t.Fatal("a version that is not newer was accepted")
			}
			if e.srv.callCount() != 0 {
				t.Fatal("the server was called")
			}
		})
	}
	t.Run("AppVersion is not X.Y.Z", func(t *testing.T) {
		e := newUpdateEnv(t, "dev")
		if _, err := e.c.DownloadUpdate(context.Background(), e.update, t.TempDir()); err == nil || e.srv.callCount() != 0 {
			t.Fatalf("err %v, calls %d", err, e.srv.callCount())
		}
	})
}

func TestDownloadUpdateTransportFailuresAreNotVerifyFailures(t *testing.T) {
	t.Run("release_not_found", func(t *testing.T) {
		e := newUpdateEnv(t, "1.0.0")
		e.dlStatus = 404
		dir := t.TempDir()
		_, err := e.c.DownloadUpdate(context.Background(), e.update, dir)
		if e := mustErrorAs[*APIError](t, err); e.Code != "release_not_found" || errors.Is(err, ErrUpdateVerify) {
			t.Fatalf("err = %v", err)
		}
		noTempFiles(t, dir)
	})
	t.Run("file URL answers 403 (expired)", func(t *testing.T) {
		e := newUpdateEnv(t, "1.0.0")
		e.fileStatus = 403
		dir := t.TempDir()
		_, err := e.c.DownloadUpdate(context.Background(), e.update, dir)
		if err == nil || errors.Is(err, ErrUpdateVerify) {
			t.Fatalf("err = %v", err)
		}
		noTempFiles(t, dir)
		if len(e.reported(t)) != 0 {
			t.Fatal("reported verify_failed for a transport error")
		}
	})
	t.Run("connection cut in the middle", func(t *testing.T) {
		e := newUpdateEnv(t, "1.0.0")
		e.fileBody = func() []byte { panic(http.ErrAbortHandler) }
		dir := t.TempDir()
		if _, err := e.c.DownloadUpdate(context.Background(), e.update, dir); err == nil {
			t.Fatal("want error")
		}
		noTempFiles(t, dir)
	})
}

func TestReportUpdate(t *testing.T) {
	e := newUpdateEnv(t, "1.0.0")
	before, _ := os.ReadFile(e.c.storePath)
	long := strings.Repeat("あ", 600)
	if err := e.c.ReportUpdate(context.Background(), "1.0.0", "1.2.3", UpdateInstalled, long); err != nil {
		t.Fatal(err)
	}
	b := e.last["/v1/updates/report"]
	if b["from_version"] != "1.0.0" || b["to_version"] != "1.2.3" || b["result"] != "installed" || b["license_key"] != testKey ||
		b["product"] != testProduct || b["device_id"] != testDeviceID || len([]rune(b["detail"].(string))) != 500 {
		t.Fatalf("body = %v", b)
	}
	if err := e.c.ReportUpdate(context.Background(), "1.0.0", "1.2.3", UpdateSkipped, ""); err != nil {
		t.Fatal(err)
	}
	if _, has := e.last["/v1/updates/report"]["detail"]; has {
		t.Fatal("empty detail should be omitted")
	}
	for _, r := range []UpdateResult{UpdateVerifyFailed, UpdateInstallFailed} {
		if err := e.c.ReportUpdate(context.Background(), "1.0.0", "1.2.3", r, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.c.ReportUpdate(context.Background(), "1.0.0", "1.2.3", "weird", ""); err == nil {
		t.Fatal("unknown result accepted")
	}
	if err := e.c.ReportUpdate(context.Background(), "", "1.2.3", UpdateSkipped, ""); err == nil {
		t.Fatal("empty from accepted")
	}
	if after, _ := os.ReadFile(e.c.storePath); string(after) != string(before) {
		t.Fatal("ReportUpdate changed the stored license")
	}
}

func TestReportUpdateServerErrors(t *testing.T) {
	s := newTestSigner(t)
	srv := newFakeServer(t, func(_ string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
		apiErr(w, 404, "device_not_activated", "")
	})
	c := newTestClient(t, srv.URL, s, &fakeClock{t: testBase}, nil)
	seed(t, c, s)
	if err := c.ReportUpdate(context.Background(), "1.0.0", "1.1.0", UpdateSkipped, ""); !errors.Is(err, ErrNotActivated) {
		t.Fatalf("err = %v", err)
	}
	// An update API error never throws the lease away; only Check decides that.
	if st := c.State(); !st.Valid {
		t.Fatalf("state = %+v", st)
	}
}
