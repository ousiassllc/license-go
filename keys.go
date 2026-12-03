package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// leaseKeyTable is the table of production lease-signing public keys:
// kid -> standard base64 (with padding) of the raw 32-byte Ed25519 public key.
//
// It is intentionally empty in this repository. The production values are
// issued by the service operator and must be filled in by the operator, e.g.
//
//	"2026-1": "<base64 of the 32-byte public key>",
//
// Until then New fails unless Config.PublicKeys is set (for example with a
// staging key). During rotation, list the old and the new kid side by side.
var leaseKeyTable = map[string]string{}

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
