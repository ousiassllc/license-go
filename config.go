package license

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Config configures a Client.
type Config struct {
	// Product is required: the product slug, e.g. "nefos-video". For a
	// full-set key, use this product's ID, not the bundle's ("nefos-full").
	Product string
	// BaseURL is required: the URL of the license service.
	BaseURL string
	// StorePath defaults to os.UserConfigDir()/ousiass/<Product>/license.json.
	StorePath string
	// DeviceLabel defaults to os.Hostname().
	DeviceLabel string
	// HTTPClient defaults to a client with a 10 second timeout. API calls never
	// follow redirects (the license key is in the request body). Downloading
	// an update file ignores its Timeout and is bounded by the context.
	HTTPClient *http.Client
	// Now is for tests. Defaults to time.Now.
	Now func() time.Time
	// AppVersion is required to use updates: the current version "X.Y.Z" (a
	// leading "v" is allowed). When it is X.Y.Z the product uses updates, so
	// UpdatePublicKeys must then hold at least one key. Any other value (e.g.
	// "dev") turns updates off: CheckUpdate never calls the server.
	AppVersion string
	// PublicKeys maps kid to the lease public key. Defaults to the embedded
	// production keys; replace it for staging.
	PublicKeys map[string]ed25519.PublicKey
	// UpdatePublicKeys maps kid to the update public key. Required when
	// AppVersion is X.Y.Z. No update key is embedded in this package: pass the
	// keys of Product for the environment of BaseURL (staging and production
	// use different keys). Keys given here are taken to belong to Product.
	UpdatePublicKeys map[string]ed25519.PublicKey
}

var (
	productPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

	defaultHTTPTimeout = 10 * time.Second
)

const maxDeviceLabelRunes = 64

// Client talks to the license service. It is safe for concurrent use.
type Client struct {
	product    string
	appVersion string
	baseURL    string
	storePath  string
	label      string
	deviceID   string
	now        func() time.Time

	apiHTTP      *http.Client // never follows redirects
	downloadHTTP *http.Client // no overall timeout

	leaseKeys  map[string]ed25519.PublicKey
	updateKeys map[string]updateKey

	// opMu serializes the operations that change the store. Reads of the
	// store need no lock: it is replaced atomically.
	opMu sync.Mutex
}

// New validates cfg and returns a Client. It does not contact the server.
func New(cfg Config) (*Client, error) {
	return newClient(cfg, defaultDeviceIDSource())
}

func newClient(cfg Config, ids deviceIDSource) (*Client, error) {
	if !productPattern.MatchString(cfg.Product) {
		return nil, errors.New("license: Config.Product must be a product slug such as \"nefos-video\"")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("license: Config.BaseURL must be an http(s) URL")
	}

	leaseKeys, err := leaseKeysFor(cfg)
	if err != nil {
		return nil, err
	}
	updateKeys, err := updateKeysFor(cfg)
	if err != nil {
		return nil, err
	}

	storePath := cfg.StorePath
	if storePath == "" {
		dir, err := ids.configDir()
		if err != nil {
			return nil, fmt.Errorf("license: no user config directory, set Config.StorePath: %w", err)
		}
		storePath = filepath.Join(dir, "ousiass", cfg.Product, "license.json")
	}

	label := cfg.DeviceLabel
	if label == "" {
		label, _ = os.Hostname()
	}
	label = truncateRunes(label, maxDeviceLabelRunes)

	deviceID, err := ids.resolve()
	if err != nil {
		return nil, err
	}

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultHTTPTimeout}
	}
	api := *hc
	api.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	dl := *hc
	dl.Timeout = 0

	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	c := &Client{
		product:      cfg.Product,
		appVersion:   cfg.AppVersion,
		baseURL:      strings.TrimRight(cfg.BaseURL, "/"),
		storePath:    storePath,
		label:        label,
		deviceID:     deviceID,
		now:          now,
		apiHTTP:      &api,
		downloadHTTP: &dl,
		leaseKeys:    leaseKeys,
		updateKeys:   updateKeys,
	}
	return c, nil
}

func leaseKeysFor(cfg Config) (map[string]ed25519.PublicKey, error) {
	var keys map[string]ed25519.PublicKey
	if cfg.PublicKeys != nil {
		keys = make(map[string]ed25519.PublicKey, len(cfg.PublicKeys))
		for kid, k := range cfg.PublicKeys {
			if len(k) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("license: Config.PublicKeys[%q] must be %d bytes", kid, ed25519.PublicKeySize)
			}
			keys[kid] = k
		}
	} else {
		var err error
		if keys, err = parseLeaseKeys(leaseKeyTable); err != nil {
			return nil, err
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("license: no lease public keys: set Config.PublicKeys (no production key is embedded in keys.go)")
	}
	return keys, nil
}

// updateKeysFor returns the update keys of cfg.Product. A product that uses
// updates (AppVersion is X.Y.Z, as CheckUpdate requires) must pass at least
// one key: without one, every downloaded update would fail verification.
func updateKeysFor(cfg Config) (map[string]updateKey, error) {
	if _, usesUpdates := parseVersion(cfg.AppVersion); usesUpdates && len(cfg.UpdatePublicKeys) == 0 {
		return nil, errors.New("license: no update public keys: set Config.UpdatePublicKeys when Config.AppVersion is X.Y.Z (no update key is embedded in the SDK)")
	}
	keys := make(map[string]updateKey, len(cfg.UpdatePublicKeys))
	for kid, k := range cfg.UpdatePublicKeys {
		if len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("license: Config.UpdatePublicKeys[%q] must be %d bytes", kid, ed25519.PublicKeySize)
		}
		keys[kid] = updateKey{product: cfg.Product, key: k}
	}
	return keys, nil
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
