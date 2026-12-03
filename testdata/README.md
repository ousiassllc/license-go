# testdata

Fixed signature vectors used by `vectors_test.go` to check that this SDK verifies
exactly what the license service signs. Every value is a made-up test value
(throwaway test keys, `FAKE` IDs, `test-product`); none of it is a production key,
token or secret.

| File | Source |
|---|---|
| `lease.json` | `ousiassllc/ousiass-license`, commit `dfd9b88b`, `worker/test/vectors/lease.json` |
| `update-signature.json` | `ousiassllc/ousiass-license`, commit `dfd9b88b`, `worker/test/vectors/update-signature.json` |

`update-signature.json` is an unmodified copy.

`lease.json` is a copy with one change: the top-level `privateKeyPkcs8Base64`
field (the test-only signing key used to generate the vector) is removed. This
SDK only verifies, so it needs the public key, the signatures and the payloads,
which are unchanged. The `format` text still describes the removed field.

Do not add private keys to this directory.
