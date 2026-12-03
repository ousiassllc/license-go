package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The vectors in testdata/ come from ousiassllc/ousiass-license (see
// testdata/README.md). They pin that this SDK verifies what the service signs.

func readVector(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func TestLeaseVectors(t *testing.T) {
	var vec struct {
		Kid          string `json:"kid"`
		PublicKeyRaw string `json:"publicKeyRawBase64"`
		Cases        []struct {
			Name  string `json:"name"`
			Now   int64  `json:"now"`
			Input struct {
				Product  string `json:"product"`
				DeviceID string `json:"deviceId"`
			} `json:"input"`
			ExpectedPayload map[string]any `json:"expectedPayload"`
			ExpectedLease   string         `json:"expectedLease"`
		} `json:"cases"`
	}
	readVector(t, "lease.json", &vec)
	if len(vec.Cases) != 2 {
		t.Fatalf("cases = %d, want 2", len(vec.Cases))
	}
	pub, err := decodePublicKey(vec.PublicKeyRaw)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{vec.Kid: pub}

	for _, c := range vec.Cases {
		t.Run(c.Name, func(t *testing.T) {
			iat := int64(c.ExpectedPayload["iat"].(float64))
			exp := int64(c.ExpectedPayload["exp"].(float64))
			if c.Now != iat {
				t.Fatalf("vector now = %d, iat = %d", c.Now, iat)
			}

			// Signature, product, device and time window all verify.
			p, reason := verifyLease(keys, c.ExpectedLease, c.Input.Product, c.Input.DeviceID, c.Now, 0, true)
			if reason != ReasonOK {
				t.Fatalf("reason = %q", reason)
			}
			if p.Product != c.Input.Product || p.Device != c.Input.DeviceID || p.Iat != iat || p.Exp != exp {
				t.Fatalf("payload = %+v", p)
			}
			// The window is [iat-600, exp).
			if _, r := verifyLease(keys, c.ExpectedLease, c.Input.Product, c.Input.DeviceID, exp-1, 0, true); r != ReasonOK {
				t.Fatalf("exp-1: %q", r)
			}
			if _, r := verifyLease(keys, c.ExpectedLease, c.Input.Product, c.Input.DeviceID, exp, 0, true); r != ReasonOfflineExpired {
				t.Fatalf("exp: %q", r)
			}

			// The signed payload equals expectedPayload, key for key.
			enc, _, _ := strings.Cut(c.ExpectedLease, ".")
			raw, err := base64.RawURLEncoding.DecodeString(enc)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, c.ExpectedPayload) {
				t.Fatalf("payload = %v, want %v", got, c.ExpectedPayload)
			}

			// A different product, device, key or kid is refused.
			if _, r := verifyLease(keys, c.ExpectedLease, "other-product", c.Input.DeviceID, c.Now, 0, true); r != ReasonInvalidLease {
				t.Errorf("other product: %q", r)
			}
			if _, r := verifyLease(keys, c.ExpectedLease, c.Input.Product, "dev_OTHER_0123456789abc", c.Now, 0, true); r != ReasonInvalidLease {
				t.Errorf("other device: %q", r)
			}
			otherKey := newTestSigner(t)
			if _, r := verifyLease(map[string]ed25519.PublicKey{vec.Kid: otherKey.pub}, c.ExpectedLease, c.Input.Product, c.Input.DeviceID, c.Now, 0, true); r != ReasonInvalidLease {
				t.Errorf("other key: %q", r)
			}
			if _, r := verifyLease(map[string]ed25519.PublicKey{"other-kid": pub}, c.ExpectedLease, c.Input.Product, c.Input.DeviceID, c.Now, 0, true); r != ReasonInvalidLease {
				t.Errorf("unknown kid: %q", r)
			}
		})
	}
}

func TestUpdateSignatureVector(t *testing.T) {
	var vec struct {
		PublicKeys map[string]struct {
			Product string `json:"product"`
			Key     string `json:"key"`
		} `json:"public_keys"`
		Valid struct {
			Kid       string `json:"kid"`
			Product   string `json:"product"`
			Version   string `json:"version"`
			OS        string `json:"os"`
			Arch      string `json:"arch"`
			SHA256    string `json:"sha256"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		} `json:"valid"`
	}
	readVector(t, "update-signature.json", &vec)
	v := vec.Valid

	table := make(map[string]updateKeyEntry, len(vec.PublicKeys))
	for kid, k := range vec.PublicKeys {
		table[kid] = updateKeyEntry{Product: k.Product, Key: k.Key}
	}
	keys, err := parseUpdateKeys(table)
	if err != nil {
		t.Fatal(err)
	}

	if got := string(updateSigningMessage(v.Product, v.Version, v.OS, v.Arch, v.SHA256)); got != v.Payload {
		t.Fatalf("signing message = %q, want %q", got, v.Payload)
	}
	if err := verifyUpdateSignature(keys, v.Kid, v.Product, v.Version, v.OS, v.Arch, v.SHA256, v.Signature); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}

	// Another product's kid holds the same key, yet is never used for this product.
	var otherKid string
	for kid, k := range vec.PublicKeys {
		if k.Product != v.Product {
			otherKid = kid
		}
	}
	if otherKid == "" {
		t.Fatal("vector has no kid of another product")
	}
	if err := verifyUpdateSignature(keys, otherKid, v.Product, v.Version, v.OS, v.Arch, v.SHA256, v.Signature); err == nil {
		t.Error("kid of another product accepted")
	}
	if err := verifyUpdateSignature(keys, v.Kid, v.Product, "1.2.4", v.OS, v.Arch, v.SHA256, v.Signature); err == nil {
		t.Error("signature accepted for another version")
	}
}
