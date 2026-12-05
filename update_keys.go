package license

import "crypto/ed25519"

// updateKey is an update-signing public key with the product it belongs to.
//
// No update key is embedded in this package: the product passes its own keys
// (one product, one environment) in Config.UpdatePublicKeys, and a key is only
// ever used for Config.Product.
type updateKey struct {
	product string
	key     ed25519.PublicKey
}
