package license

import (
	"errors"
	"fmt"
	"time"
)

var (
	// ErrInvalidKey: unknown key (404 license_not_found), key of another
	// product (403 product_mismatch) or a malformed key.
	ErrInvalidKey = errors.New("license: invalid license key")

	// ErrInactive: the license is not active (403 license_inactive). Use
	// errors.As with *InactiveError to read the Reason.
	ErrInactive = errors.New("license: inactive")

	// ErrNotActivated: this device is not activated (404 device_not_activated),
	// or there is no stored license to operate on.
	ErrNotActivated = errors.New("license: device not activated")

	// ErrUpdateVerify: the size, sha256 or signature of an update file does
	// not match.
	ErrUpdateVerify = errors.New("license: update verification failed")
)

// InactiveError is returned for 403 license_inactive. errors.Is(err,
// ErrInactive) is true.
type InactiveError struct {
	// Reason is error.reason of the API: canceled / unpaid / incomplete /
	// paused / revoked / unassigned / expired.
	Reason string
}

func (e *InactiveError) Error() string {
	if e.Reason == "" {
		return ErrInactive.Error()
	}
	return fmt.Sprintf("%s (%s)", ErrInactive.Error(), e.Reason)
}

func (e *InactiveError) Is(target error) bool { return target == ErrInactive }

// Device is a registered device of a key.
type Device struct {
	DeviceID    string    `json:"deviceId"`
	DeviceLabel string    `json:"deviceLabel"`
	LastSeenAt  time.Time `json:"lastSeenAt"`
}

// DeviceLimitError is returned by Activate for 409 device_limit_reached.
type DeviceLimitError struct {
	// Devices are the devices registered for the key. Let the user pick one
	// and pass its DeviceID to DeactivateDevice.
	Devices []Device
}

func (e *DeviceLimitError) Error() string {
	return fmt.Sprintf("license: device limit reached (%d devices registered)", len(e.Devices))
}

// APIError is any other unexpected answer from the API (400, other 4xx, 429,
// 5xx).
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("license: unexpected API response: HTTP %d", e.Status)
	}
	return fmt.Sprintf("license: API error: HTTP %d %s: %s", e.Status, e.Code, e.Message)
}
