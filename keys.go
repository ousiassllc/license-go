package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// leaseKeyTable is the table of production lease-signing public keys:
// kid -> standard base64 (with padding) of the raw 32-byte Ed25519 public key.
//
// Only production keys belong here. A staging key is passed through
// Config.PublicKeys instead. During rotation, list the old and the new kid
// side by side.
var leaseKeyTable = map[string]string{
	"lic-production-1": "gwx0yPswMh5GfuJKmgEuW5+5BgOX9Y8fsAODvroWktc=",
}

// parseLeaseKeys decodes a kid -> base64 table into public keys.
func parseLeaseKeys(table map[string]string) (map[string]ed25519.PublicKey, error) {
	keys := make(map[string]ed25519.PublicKey, len(table))
	for kid, b64 := range table {
		key, err := decodePublicKey(b64)
		if err != nil {
			return nil, fmt.Errorf("license: lease key %q: %w", kid, err)
		}
		keys[kid] = key
	}
	return keys, nil
}

func decodePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}
