package license

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
)

const grace = 7 * 86400

// grantServer answers activate / validate with a fresh lease; the other paths fail the test.
func grantServer(t *testing.T, s testSigner, clock *fakeClock, mutate func(*leasePayload)) *fakeServer {
	t.Helper()
	return newFakeServer(t, func(path string, body map[string]any, w http.ResponseWriter, r *http.Request) {
		if path != "/v1/licenses/activate" && path != "/v1/licenses/validate" {
			t.Errorf("unexpected path %s", path)
		}
		now := clock.Now().Unix()
		writeJSON(w, 200, map[string]any{
			"valid":    true,
			"lease":    s.lease(t, now, now+grace, mutate),
			"licensee": map[string]any{"type": "organization", "organization_name": "Acme"},
		})
	})
}

func TestActivateStoresKeyAndLease(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	var got map[string]any
	srv := newFakeServer(t, func(path string, body map[string]any, w http.ResponseWriter, r *http.Request) {
		got = body
		if path != "/v1/licenses/activate" || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request: %s %s %s", r.Method, path, r.Header.Get("Content-Type"))
		}
		writeJSON(w, 200, map[string]any{
			"valid": true, "lease": s.lease(t, testBase, testBase+grace, func(p *leasePayload) { p.Priority = true; p.Warn = "payment_past_due" }),
			"licensee": map[string]any{"type": "organization", "organization_name": "Acme"},
		})
	})
	c := newTestClient(t, srv.URL+"/", s, clock, func(c *Config) { c.DeviceLabel = strings.Repeat("あ", 100) })

	st, err := c.Activate(context.Background(), " ous-7k3qm-0abcd-efghj-kmnpq ")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Valid || st.Reason != ReasonOK || st.Offline || st.Plan != "test-standard-monthly" || !st.PrioritySupport ||
		st.MaxDevices != 3 || st.Warning != "payment_past_due" || st.MaskedKey != "OUS-7K3Q-…" ||
		st.LicenseeType != "organization" || st.OrganizationName != "Acme" || st.LeaseExpiresAt.Unix() != testBase+grace {
		t.Fatalf("state = %+v", st)
	}
	if got["license_key"] != testKey || got["product"] != testProduct || got["device_id"] != testDeviceID {
		t.Fatalf("request body = %v", got)
	}
	if l := got["device_label"].(string); len([]rune(l)) != 64 {
		t.Fatalf("device_label has %d runes, want 64", len([]rune(l)))
	}
	// The state survives a restart: a new client on the same file, no network.
	if st2 := c.State(); !st2.Valid || !st2.Offline || st2.OrganizationName != "Acme" {
		t.Fatalf("State() = %+v", st2)
	}
}

func TestStoreFileIsPrivateAndAtomic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	c := newTestClient(t, grantServer(t, s, clock, nil).URL, s, clock, nil)
	if _, err := c.Activate(context.Background(), testKey); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(c.storePath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("store mode = %v, want 0600", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(strings.TrimSuffix(c.storePath, "license.json"))
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestActivateErrors(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	tests := []struct {
		name   string
		status int
		body   string
		check  func(t *testing.T, err error)
	}{
		{"inactive", 403, `{"error":{"code":"license_inactive","reason":"canceled"}}`, func(t *testing.T, err error) {
			if !errors.Is(err, ErrInactive) || mustErrorAs[*InactiveError](t, err).Reason != "canceled" {
				t.Fatalf("err = %v", err)
			}
		}},
		{"product mismatch", 403, `{"error":{"code":"product_mismatch"}}`, func(t *testing.T, err error) {
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("err = %v", err)
			}
		}},
		{"not found", 404, `{"error":{"code":"license_not_found"}}`, func(t *testing.T, err error) {
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("err = %v", err)
			}
		}},
		{"device limit", 409, `{"error":{"code":"device_limit_reached","devices":[{"device_id":"dev_A_0123456789abcdef","device_label":"PC-A","last_seen_at":1700000000},{"device_id":"dev_B_0123456789abcdef","device_label":"PC-B","last_seen_at":0}]}}`, func(t *testing.T, err error) {
			e := mustErrorAs[*DeviceLimitError](t, err)
			if len(e.Devices) != 2 || e.Devices[0].DeviceID != "dev_A_0123456789abcdef" || e.Devices[0].DeviceLabel != "PC-A" ||
				e.Devices[0].LastSeenAt.Unix() != 1700000000 || !e.Devices[1].LastSeenAt.IsZero() {
				t.Fatalf("devices = %+v", e.Devices)
			}
		}},
		{"500 is an error on activate", 500, `{"error":{"code":"internal_error"}}`, func(t *testing.T, err error) {
			if e := mustErrorAs[*APIError](t, err); e.Status != 500 || e.Code != "internal_error" {
				t.Fatalf("err = %+v", e)
			}
		}},
		{"429 is an error on activate", 429, `{"error":{"code":"rate_limited"}}`, func(t *testing.T, err error) {
			if e := mustErrorAs[*APIError](t, err); e.Status != 429 {
				t.Fatalf("err = %+v", e)
			}
		}},
		{"html from a proxy", 502, `<html>bad gateway</html>`, func(t *testing.T, err error) {
			if e := mustErrorAs[*APIError](t, err); e.Status != 502 || e.Code != "" {
				t.Fatalf("err = %+v", e)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newFakeServer(t, func(_ string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			c := newTestClient(t, srv.URL, s, clock, nil)
			st, err := c.Activate(context.Background(), testKey)
			if err == nil || st.Valid {
				t.Fatalf("state %+v, err %v", st, err)
			}
			tt.check(t, err)
			if _, statErr := os.Stat(c.storePath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("a failed Activate wrote the store (%v)", statErr)
			}
		})
	}
}

func TestActivateMalformedKeyDoesNotCallServer(t *testing.T) {
	s := newTestSigner(t)
	srv := grantServer(t, s, &fakeClock{t: testBase}, nil)
	c := newTestClient(t, srv.URL, s, &fakeClock{t: testBase}, nil)
	if _, err := c.Activate(context.Background(), "not-a-key"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("err = %v", err)
	}
	if srv.callCount() != 0 {
		t.Fatal("the server was called")
	}
}

func TestActivateFailureKeepsExistingLicense(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	fail := false
	srv := newFakeServer(t, func(_ string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
		if fail {
			apiErr(w, 409, "device_limit_reached", "")
			return
		}
		writeJSON(w, 200, map[string]any{"valid": true, "lease": s.lease(t, testBase, testBase+grace, nil), "licensee": map[string]any{"type": "personal"}})
	})
	c := newTestClient(t, srv.URL, s, clock, nil)
	if _, err := c.Activate(context.Background(), testKey); err != nil {
		t.Fatal(err)
	}
	fail = true
	if _, err := c.Activate(context.Background(), "OUS-AAAAA-BBBBB-CCCCC-DDDDD"); err == nil {
		t.Fatal("want error")
	}
	if st := c.State(); !st.Valid || st.MaskedKey != "OUS-7K3Q-…" {
		t.Fatalf("existing license lost: %+v", st)
	}
}

func TestActivateAcceptsLeaseDespiteWrongClockButNotWrongSignature(t *testing.T) {
	s := newTestSigner(t)
	// The user's clock is a year behind the server.
	clock := &fakeClock{t: testBase - 365*86400}
	c := newTestClient(t, grantServer(t, s, &fakeClock{t: testBase}, nil).URL, s, clock, nil)
	st, err := c.Activate(context.Background(), testKey)
	if err != nil {
		t.Fatalf("fresh lease rejected for the clock: %v", err)
	}
	if st.Valid {
		t.Fatalf("a lease issued a year in the future must not count as valid by the local clock: %+v", st)
	}
	if _, statErr := os.Stat(c.storePath); statErr != nil {
		t.Fatalf("the lease was not stored: %v", statErr)
	}

	for name, mutate := range map[string]func(*leasePayload){
		"another device":  func(p *leasePayload) { p.Device = "dev_OTHER_0123456789abc" },
		"another product": func(p *leasePayload) { p.Product = "other-product" },
		"unknown kid":     func(p *leasePayload) { p.Kid = "nope" },
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			c := newTestClient(t, grantServer(t, s, &fakeClock{t: testBase}, mutate).URL, s, &fakeClock{t: testBase}, nil)
			if _, err := c.Activate(context.Background(), testKey); err == nil {
				t.Fatal("a lease that fails verification was accepted")
			}
			if _, statErr := os.Stat(c.storePath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("a lease that fails verification was stored")
			}
		})
	}
}

// activated returns a client that has activated against a server answering by h.
func activated(t *testing.T, s testSigner, clock *fakeClock, h func(path string, w http.ResponseWriter)) (*Client, *fakeServer) {
	t.Helper()
	online := true
	var srv *fakeServer
	srv = newFakeServer(t, func(path string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
		if online && path == "/v1/licenses/activate" {
			now := clock.Now().Unix()
			writeJSON(w, 200, map[string]any{"valid": true, "lease": s.lease(t, now, now+grace, nil), "licensee": map[string]any{"type": "personal"}})
			online = false
			return
		}
		h(path, w)
	})
	c := newTestClient(t, srv.URL, s, clock, nil)
	if _, err := c.Activate(context.Background(), testKey); err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func TestCheckWithoutKeyDoesNotCallServer(t *testing.T) {
	s := newTestSigner(t)
	srv := grantServer(t, s, &fakeClock{t: testBase}, nil)
	c := newTestClient(t, srv.URL, s, &fakeClock{t: testBase}, nil)
	st, err := c.Check(context.Background())
	if err != nil || st.Valid || st.Reason != ReasonNotActivated || srv.callCount() != 0 {
		t.Fatalf("state %+v, err %v, calls %d", st, err, srv.callCount())
	}
}

func TestCheckRefreshesLease(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	c, _ := activated(t, s, clock, func(path string, w http.ResponseWriter) {
		now := clock.Now().Unix()
		writeJSON(w, 200, map[string]any{"valid": true, "lease": s.lease(t, now, now+grace, func(p *leasePayload) { p.Plan = "test-upgraded" }),
			"licensee": map[string]any{"type": "personal"}})
	})
	clock.set(testBase + 86400)
	st, err := c.Check(context.Background())
	if err != nil || !st.Valid || st.Offline || st.Plan != "test-upgraded" || st.LeaseExpiresAt.Unix() != testBase+86400+grace {
		t.Fatalf("state %+v, err %v", st, err)
	}
}

func TestCheckOfflineClassUsesStoredLease(t *testing.T) {
	s := newTestSigner(t)
	for name, answer := range map[string]func(w http.ResponseWriter){
		"500":          func(w http.ResponseWriter) { apiErr(w, 500, "internal_error", "") },
		"503 html":     func(w http.ResponseWriter) { w.WriteHeader(503); _, _ = w.Write([]byte("<html>")) },
		"429":          func(w http.ResponseWriter) { apiErr(w, 429, "rate_limited", "") },
		"200 not json": func(w http.ResponseWriter) { _, _ = w.Write([]byte("<html>captive portal</html>")) },
		"200 no lease": func(w http.ResponseWriter) { writeJSON(w, 200, map[string]any{"valid": true}) },
		"connection cut": func(w http.ResponseWriter) {
			panic(http.ErrAbortHandler)
		},
	} {
		t.Run(name, func(t *testing.T) {
			clock := &fakeClock{t: testBase}
			c, _ := activated(t, s, clock, func(_ string, w http.ResponseWriter) { answer(w) })
			clock.set(testBase + 3*86400)
			st, err := c.Check(context.Background())
			if err != nil || !st.Valid || !st.Offline || st.Reason != ReasonOK {
				t.Fatalf("state %+v, err %v", st, err)
			}
			clock.set(testBase + grace)
			st, err = c.Check(context.Background())
			if err != nil || st.Valid || st.Reason != ReasonOfflineExpired {
				t.Fatalf("after the grace period: state %+v, err %v", st, err)
			}
		})
	}
}

func TestCheckOfflineWhenServerIsDown(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	c, srv := activated(t, s, clock, func(string, http.ResponseWriter) {})
	srv.Close()
	clock.set(testBase + 86400)
	st, err := c.Check(context.Background())
	if err != nil || !st.Valid || !st.Offline {
		t.Fatalf("state %+v, err %v", st, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if st, err = c.Check(ctx); err != nil || !st.Valid || !st.Offline {
		t.Fatalf("cancelled context: state %+v, err %v", st, err)
	}
}

func TestClockRollbackIsDetectedAcrossRestarts(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	c, _ := activated(t, s, clock, func(_ string, w http.ResponseWriter) { apiErr(w, 500, "internal_error", "") })
	// Offline checks move the largest seen time forward.
	clock.set(testBase + 5*86400)
	if st, _ := c.Check(context.Background()); !st.Valid {
		t.Fatalf("state %+v", st)
	}
	// The user winds the clock back by more than 600 seconds to stretch the grace period.
	clock.set(testBase + 5*86400 - 601)
	if st := c.State(); st.Valid || st.Reason != ReasonClockRollback {
		t.Fatalf("State() = %+v, want clock_rollback", st)
	}
	if st, err := c.Check(context.Background()); err != nil || st.Valid || st.Reason != ReasonClockRollback {
		t.Fatalf("Check() = %+v, %v, want clock_rollback", st, err)
	}
	// Within the tolerance it is fine.
	clock.set(testBase + 5*86400 - 600)
	if st := c.State(); !st.Valid {
		t.Fatalf("State() = %+v", st)
	}
}

func TestCheckInactiveDeletesLeaseKeepsKey(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	state := "inactive"
	c, _ := activated(t, s, clock, func(_ string, w http.ResponseWriter) {
		if state == "inactive" {
			apiErr(w, 403, "license_inactive", "unpaid")
			return
		}
		now := clock.Now().Unix()
		writeJSON(w, 200, map[string]any{"valid": true, "lease": s.lease(t, now, now+grace, nil), "licensee": map[string]any{"type": "personal"}})
	})
	st, err := c.Check(context.Background())
	if err != nil || st.Valid || st.Reason != ReasonInactive || st.InactiveReason != "unpaid" || st.MaskedKey != "OUS-7K3Q-…" {
		t.Fatalf("state %+v, err %v", st, err)
	}
	// The stored lease is gone: the offline path no longer grants access.
	d, _ := loadStore(c.storePath)
	if d.Lease != "" || d.LicenseKey != testKey {
		t.Fatalf("store = %+v", d)
	}
	if st := c.State(); st.Valid || st.Reason != ReasonInactive || st.InactiveReason != "unpaid" {
		t.Fatalf("State() = %+v", st)
	}
	// After paying, the same key works again (D-05).
	state = "active"
	if st, err := c.Check(context.Background()); err != nil || !st.Valid || st.InactiveReason != "" {
		t.Fatalf("state %+v, err %v", st, err)
	}
}

func TestCheckNotFoundDeletesLocalLicense(t *testing.T) {
	s := newTestSigner(t)
	for name, answer := range map[string]func(w http.ResponseWriter){
		"device_not_activated": func(w http.ResponseWriter) { apiErr(w, 404, "device_not_activated", "") },
		"license_not_found":    func(w http.ResponseWriter) { apiErr(w, 404, "license_not_found", "") },
	} {
		t.Run(name, func(t *testing.T) {
			clock := &fakeClock{t: testBase}
			c, _ := activated(t, s, clock, func(_ string, w http.ResponseWriter) { answer(w) })
			st, err := c.Check(context.Background())
			if err != nil || st.Valid || st.Reason != ReasonNotActivated {
				t.Fatalf("state %+v, err %v", st, err)
			}
			if _, statErr := os.Stat(c.storePath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("store still exists")
			}
		})
	}
}

func TestCheckBadRequestKeepsLease(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	c, _ := activated(t, s, clock, func(_ string, w http.ResponseWriter) { apiErr(w, 400, "invalid_request", "") })
	st, err := c.Check(context.Background())
	if e := mustErrorAs[*APIError](t, err); e.Status != 400 {
		t.Fatalf("err = %v", err)
	}
	if !st.Valid || !st.Offline {
		t.Fatalf("a 400 must keep the lease: %+v", st)
	}
}

func TestCheckRejectsLeaseOfAnotherDevice(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	c, _ := activated(t, s, clock, func(_ string, w http.ResponseWriter) {
		writeJSON(w, 200, map[string]any{"valid": true, "lease": s.lease(t, testBase, testBase+grace, func(p *leasePayload) { p.Device = "dev_OTHER_0123456789abc" })})
	})
	st, err := c.Check(context.Background())
	if err == nil || st.Valid {
		t.Fatalf("state %+v, err %v", st, err)
	}
}

func TestDeactivate(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	t.Run("success removes the local license", func(t *testing.T) {
		var got map[string]any
		srv := newFakeServer(t, func(path string, body map[string]any, w http.ResponseWriter, _ *http.Request) {
			got = body
			writeJSON(w, 200, map[string]any{"deactivated": true})
		})
		c := newTestClient(t, srv.URL, s, clock, nil)
		seed(t, c, s)
		if err := c.Deactivate(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got["device_id"] != testDeviceID || got["license_key"] != testKey {
			t.Fatalf("body = %v", got)
		}
		if st := c.State(); st.Reason != ReasonNotActivated {
			t.Fatalf("State() = %+v", st)
		}
	})
	t.Run("network failure keeps it so that it can be retried", func(t *testing.T) {
		srv := newFakeServer(t, func(string, map[string]any, http.ResponseWriter, *http.Request) {})
		c := newTestClient(t, srv.URL, s, clock, nil)
		seed(t, c, s)
		srv.Close()
		if err := c.Deactivate(context.Background()); err == nil {
			t.Fatal("want error")
		}
		if st := c.State(); !st.Valid {
			t.Fatalf("State() = %+v", st)
		}
	})
	t.Run("500 keeps it", func(t *testing.T) {
		srv := newFakeServer(t, func(_ string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
			apiErr(w, 500, "internal_error", "")
		})
		c := newTestClient(t, srv.URL, s, clock, nil)
		seed(t, c, s)
		if err := c.Deactivate(context.Background()); err == nil {
			t.Fatal("want error")
		}
		if st := c.State(); !st.Valid {
			t.Fatalf("State() = %+v", st)
		}
	})
	t.Run("already gone on the server counts as done", func(t *testing.T) {
		srv := newFakeServer(t, func(_ string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
			apiErr(w, 404, "device_not_activated", "")
		})
		c := newTestClient(t, srv.URL, s, clock, nil)
		seed(t, c, s)
		if err := c.Deactivate(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := c.State(); st.Reason != ReasonNotActivated {
			t.Fatalf("State() = %+v", st)
		}
	})
	t.Run("nothing stored", func(t *testing.T) {
		srv := newFakeServer(t, func(string, map[string]any, http.ResponseWriter, *http.Request) { t.Error("called") })
		c := newTestClient(t, srv.URL, s, clock, nil)
		if err := c.Deactivate(context.Background()); !errors.Is(err, ErrNotActivated) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestDeactivateDeviceLeavesLocalStateAlone(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	var got map[string]any
	srv := newFakeServer(t, func(path string, body map[string]any, w http.ResponseWriter, _ *http.Request) {
		got = body
		writeJSON(w, 200, map[string]any{"deactivated": true})
	})
	c := newTestClient(t, srv.URL, s, clock, nil)
	if err := c.DeactivateDevice(context.Background(), strings.ToLower(testKey), "dev_A_0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if got["license_key"] != testKey || got["device_id"] != "dev_A_0123456789abcdef" || got["product"] != testProduct {
		t.Fatalf("body = %v", got)
	}
	if _, err := os.Stat(c.storePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("DeactivateDevice wrote the local store")
	}
	if err := c.DeactivateDevice(context.Background(), "bad", "dev_A_0123456789abcdef"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("err = %v", err)
	}
	if err := c.DeactivateDevice(context.Background(), testKey, "../x"); err == nil {
		t.Fatal("want error for a malformed device ID")
	}
}

func TestAPICallsDoNotFollowRedirects(t *testing.T) {
	s := newTestSigner(t)
	leaked := false
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	t.Cleanup(evil.Close)
	srv := newFakeServer(t, func(_ string, _ map[string]any, w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusTemporaryRedirect)
	})
	c := newTestClient(t, srv.URL, s, &fakeClock{t: testBase}, nil)
	if _, err := c.Activate(context.Background(), testKey); err == nil {
		t.Fatal("want error")
	}
	if leaked {
		t.Fatal("the license key was sent to the redirect target")
	}
}

// seed stores a valid license without any server.
func seed(t *testing.T, c *Client, s testSigner) {
	t.Helper()
	now := c.now().Unix()
	err := saveStore(c.storePath, storeData{LicenseKey: testKey, Lease: s.lease(t, now, now+grace, nil), MaxSeenUnix: now, Licensee: licensee{Type: "personal"}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	s := newTestSigner(t)
	ids := deviceIDSource{
		protectedID: func(string) (string, error) { return testDeviceID, nil },
		configDir:   func() (string, error) { return t.TempDir(), nil },
	}
	keys := map[string]ed25519.PublicKey{testKid: s.pub}
	good := Config{Product: testProduct, BaseURL: "https://license.example.test", PublicKeys: keys}
	if _, err := newClient(good, ids); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no product":        func(c *Config) { c.Product = "" },
		"bundle-like slash": func(c *Config) { c.Product = "a/b" },
		"no base URL":       func(c *Config) { c.BaseURL = "" },
		"ftp base URL":      func(c *Config) { c.BaseURL = "ftp://x" },
		"short lease key":   func(c *Config) { c.PublicKeys = map[string]ed25519.PublicKey{testKid: s.pub[:5]} },
		"short update key":  func(c *Config) { c.UpdatePublicKeys = map[string]ed25519.PublicKey{"k": s.pub[:5]} },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := good
			mod(&cfg)
			if _, err := newClient(cfg, ids); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestDefaultStorePath(t *testing.T) {
	s := newTestSigner(t)
	dir := t.TempDir()
	c, err := newClient(Config{Product: testProduct, BaseURL: "https://x.test", PublicKeys: map[string]ed25519.PublicKey{testKid: s.pub}}, deviceIDSource{
		protectedID: func(string) (string, error) { return testDeviceID, nil },
		configDir:   func() (string, error) { return dir, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := dir + string(os.PathSeparator) + "ousiass" + string(os.PathSeparator) + testProduct + string(os.PathSeparator) + "license.json"; c.storePath != want {
		t.Fatalf("storePath = %q, want %q", c.storePath, want)
	}
}

func TestReactivateAfterDeviceWasRemoved(t *testing.T) {
	s := newTestSigner(t)
	clock := &fakeClock{t: testBase}
	removed := false
	srv := newFakeServer(t, func(path string, _ map[string]any, w http.ResponseWriter, _ *http.Request) {
		if path == "/v1/licenses/validate" && removed {
			apiErr(w, 404, "device_not_activated", "")
			return
		}
		now := clock.Now().Unix()
		writeJSON(w, 200, map[string]any{"valid": true, "lease": s.lease(t, now, now+grace, nil), "licensee": map[string]any{"type": "personal"}})
	})
	c := newTestClient(t, srv.URL, s, clock, nil)
	if _, err := c.Activate(context.Background(), testKey); err != nil {
		t.Fatal(err)
	}
	removed = true
	if st, err := c.Check(context.Background()); err != nil || st.Reason != ReasonNotActivated {
		t.Fatalf("state %+v, err %v", st, err)
	}
	removed = false
	if st, err := c.Activate(context.Background(), testKey); err != nil || !st.Valid {
		t.Fatalf("state %+v, err %v", st, err)
	}
}
