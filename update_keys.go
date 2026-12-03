package license

import (
	"crypto/ed25519"
	"fmt"
)

// updateKeyEntry is one update-signing public key and the product it belongs
// to. Key is the standard base64 (with padding) of the raw 32-byte Ed25519
// public key.
type updateKeyEntry struct {
	Product string
	Key     string
}

// updateKeyTable is the table of production update-signing public keys:
// kid -> {product, key}. It is kept apart from the lease keys (keys.go).
//
// It is intentionally empty in this repository. The production values are
// issued by the service operator and must be filled in by the operator, e.g.
//
//	"upd-<product>-2026-1": {Product: "<product>", Key: "<base64 of the 32-byte public key>"},
//
// A key is only ever used for Config.Product: entries of another product are
// ignored. Staging keys are not embedded; pass them in Config.UpdatePublicKeys.
var updateKeyTable = map[string]updateKeyEntry{}

// updateKey is a decoded update-signing public key with its product.
type updateKey struct {
	product string
	key     ed25519.PublicKey
}

func parseUpdateKeys(table map[string]updateKeyEntry) (map[string]updateKey, error) {
	keys := make(map[string]updateKey, len(table))
	for kid, e := range table {
		key, err := decodePublicKey(e.Key)
		if err != nil {
			return nil, fmt.Errorf("license: update key %q: %w", kid, err)
		}
		keys[kid] = updateKey{product: e.Product, key: key}
	}
	return keys, nil
}
