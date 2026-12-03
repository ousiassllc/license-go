// Package license is a small client for the Ousiass license service.
//
// It does four things and nothing else:
//
//  1. POST to the activate / validate / deactivate API.
//  2. Store the signed lease locally and verify its Ed25519 signature.
//  3. Decide the 7-day offline grace period from the lease expiry.
//  4. Check for, download and verify updates, and report the result
//     (/v1/updates/check, download, report). Swapping the executable and
//     restarting are the product's job.
//
// The package has no UI, no goroutines, no global state and writes nothing to
// standard output. Periodic execution (Check every 24 hours, CheckUpdate every
// 6 hours) is up to the product.
//
// Products are free to skip this package and POST to the API directly; the
// API contract and the lease format are documented in the service's API
// specification.
package license
