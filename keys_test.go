package license

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"testing"
)

const (
	productionLeaseKid  = "lic-production-1"
	productionLeaseSPKI = "MCowBQYDK2VwAyEAgwx0yPswMh5GfuJKmgEuW5+5BgOX9Y8fsAODvroWktc="
)

// The embedded raw key must be the same Ed25519 public key as the SPKI the
// operator published.
func TestProductionLeaseKeyMatchesSPKI(t *testing.T) {
	der, err := base64.StdEncoding.DecodeString(productionLeaseSPKI)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	spkiKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("SPKI key type = %T, want ed25519.PublicKey", parsed)
	}
	if !bytes.Equal(der[len(der)-ed25519.PublicKeySize:], spkiKey) {
		t.Fatal("SPKI tail is not the parsed public key")
	}

	keys, err := parseLeaseKeys(leaseKeyTable)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("leaseKeyTable has %d keys, want only the production key", len(keys))
	}
	raw, ok := keys[productionLeaseKid]
	if !ok {
		t.Fatalf("leaseKeyTable has no %q", productionLeaseKid)
	}
	if !bytes.Equal(raw, spkiKey) {
		t.Fatal("embedded raw key differs from SPKI key")
	}
}

// Without Config.PublicKeys, New uses the embedded production key.
func TestLeaseKeysForDefaultsToProductionKey(t *testing.T) {
	keys, err := leaseKeysFor(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := keys[productionLeaseKid]; !ok || len(keys) != 1 {
		t.Fatalf("default lease keys = %v, want only %q", keys, productionLeaseKid)
	}
}
