package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerifyLease(t *testing.T) {
	s := newTestSigner(t)
	other := newTestSigner(t)
	keys := map[string]ed25519.PublicKey{testKid: s.pub}
	now := testBase + 1000
	exp := testBase + 7*86400
	good := s.lease(t, testBase, exp, nil)

	tests := []struct {
		name    string
		lease   string
		product string
		device  string
		now     int64
		maxSeen int64
		want    string
	}{
		{"ok", good, testProduct, testDeviceID, now, 0, ReasonOK},
		{"product differs", good, "other-product", testDeviceID, now, 0, ReasonInvalidLease},
		{"device differs (copied lease)", good, testProduct, "dev_OTHER_0123456789abc", now, 0, ReasonInvalidLease},
		{"signed by another key", other.lease(t, testBase, exp, nil), testProduct, testDeviceID, now, 0, ReasonInvalidLease},
		{"unknown kid", s.lease(t, testBase, exp, func(p *leasePayload) { p.Kid = "nope" }), testProduct, testDeviceID, now, 0, ReasonInvalidLease},
		{"unknown format version", s.lease(t, testBase, exp, func(p *leasePayload) { p.V = 2 }), testProduct, testDeviceID, now, 0, ReasonInvalidLease},
		{"no dot", strings.ReplaceAll(good, ".", ""), testProduct, testDeviceID, now, 0, ReasonInvalidLease},
		{"two dots", good + ".x", testProduct, testDeviceID, now, 0, ReasonInvalidLease},
		{"empty", "", testProduct, testDeviceID, now, 0, ReasonInvalidLease},
		{"exp is exclusive", good, testProduct, testDeviceID, exp, 0, ReasonOfflineExpired},
		{"last second", good, testProduct, testDeviceID, exp - 1, 0, ReasonOK},
		{"iat - 600 is allowed", good, testProduct, testDeviceID, testBase - 600, 0, ReasonOK},
		{"iat - 601 is a rollback", good, testProduct, testDeviceID, testBase - 601, 0, ReasonClockRollback},
		{"maxSeen - 600 is allowed", good, testProduct, testDeviceID, now, now + 600, ReasonOK},
		{"maxSeen - 601 is a rollback", good, testProduct, testDeviceID, now, now + 601, ReasonClockRollback},
		{"rollback wins over expiry", good, testProduct, testDeviceID, exp + 100, exp + 100 + 601, ReasonClockRollback},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := verifyLease(keys, tt.lease, tt.product, tt.device, tt.now, tt.maxSeen, true)
			if got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("time checks can be skipped; signature, product and device cannot", func(t *testing.T) {
		if _, got := verifyLease(keys, good, testProduct, testDeviceID, exp+10, now, false); got != ReasonOK {
			t.Fatalf("skip time: %q", got)
		}
		if _, got := verifyLease(keys, good, "other-product", testDeviceID, now, 0, false); got != ReasonInvalidLease {
			t.Fatalf("skip time, wrong product: %q", got)
		}
	})

	t.Run("a payload altered after signing is rejected", func(t *testing.T) {
		enc, sig, _ := strings.Cut(good, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(enc)
		forged := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"exp":`+"1700604800", `"exp":`+"1900604800", 1)))
		if forged == enc {
			t.Fatal("test bug: payload not altered")
		}
		if _, got := verifyLease(keys, forged+"."+sig, testProduct, testDeviceID, now, 0, true); got != ReasonInvalidLease {
			t.Fatalf("forged lease: %q", got)
		}
	})

	t.Run("payload fields", func(t *testing.T) {
		l := s.lease(t, testBase, exp, func(p *leasePayload) { p.Priority = true; p.Warn = "payment_past_due"; p.MaxDevices = 5 })
		p, got := verifyLease(keys, l, testProduct, testDeviceID, now, 0, true)
		if got != ReasonOK || !p.Priority || p.Warn != "payment_past_due" || p.MaxDevices != 5 || p.Exp != exp || p.Plan != "test-standard-monthly" {
			t.Fatalf("payload = %+v, reason %q", p, got)
		}
	})
}

func TestNormalizeKey(t *testing.T) {
	const want = "OUS-7K3QM-0ABCD-EFGHJ-KMNPQ"
	for _, in := range []string{testKey, strings.ToLower(testKey), " ous 7k3qm 0abcd efghj kmnpq\n", "OUS7K3QM0ABCDEFGHJKMNPQ"} {
		if got, ok := normalizeKey(in); !ok || got != want {
			t.Errorf("normalizeKey(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "OUS-7K3QM", "XYZ-7K3QM-0ABCD-EFGHJ-KMNPQ", "OUS-7K3QI-0ABCD-EFGHJ-KMNPQ", "OUS-7K3QM-0ABCD-EFGHJ-KMNPQQ", "OUS-7K3Q!-0ABCD-EFGHJ-KMNPQ"} {
		if got, ok := normalizeKey(in); ok {
			t.Errorf("normalizeKey(%q) = %q, want rejection", in, got)
		}
	}
}

func TestMaskKey(t *testing.T) {
	if got := maskKey(testKey); got != "OUS-7K3Q-…" {
		t.Fatalf("maskKey = %q", got)
	}
	if got := maskKey(""); got != "" {
		t.Fatalf("maskKey(empty) = %q", got)
	}
}
