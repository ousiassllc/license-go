package license

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// maxResponseBytes bounds the JSON answers of the API.
const maxResponseBytes = 1 << 20

// Error codes of the API.
const (
	codeLicenseInactive    = "license_inactive"
	codeProductMismatch    = "product_mismatch"
	codeLicenseNotFound    = "license_not_found"
	codeDeviceNotActivated = "device_not_activated"
	codeDeviceLimitReached = "device_limit_reached"
)

// baseRequest holds the fields common to all API requests.
type baseRequest struct {
	LicenseKey string `json:"license_key"`
	Product    string `json:"product"`
	DeviceID   string `json:"device_id"`
}

type activateRequest struct {
	baseRequest
	DeviceLabel string `json:"device_label,omitempty"`
}

func (c *Client) base(key string) baseRequest {
	return baseRequest{LicenseKey: key, Product: c.product, DeviceID: c.deviceID}
}

// post sends a JSON POST and returns the status and the (bounded) body. An
// error means no complete HTTP answer was received (network failure, timeout,
// cancellation).
func (c *Client) post(ctx context.Context, path string, in any) (int, []byte, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.apiHTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, body, nil
}

// apiError is the error object of the API: {"error":{"code":...}}.
type apiError struct {
	Code    string
	Reason  string
	Message string
	Devices []Device
}

func parseAPIError(body []byte) apiError {
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
			Devices []struct {
				DeviceID    string `json:"device_id"`
				DeviceLabel string `json:"device_label"`
				LastSeenAt  int64  `json:"last_seen_at"`
			} `json:"devices"`
		} `json:"error"`
	}
	// A body that is not an API error (an HTML page of a proxy, say) leaves the
	// zero value: no code, so callers treat it as unrecognized.
	_ = json.Unmarshal(body, &env)
	e := apiError{Code: env.Error.Code, Reason: env.Error.Reason, Message: env.Error.Message}
	for _, d := range env.Error.Devices {
		dev := Device{DeviceID: d.DeviceID, DeviceLabel: d.DeviceLabel}
		if d.LastSeenAt > 0 {
			dev.LastSeenAt = time.Unix(d.LastSeenAt, 0).UTC()
		}
		e.Devices = append(e.Devices, dev)
	}
	return e
}

// mapError turns a non-200 answer into the error of the public API.
func mapError(status int, body []byte) error {
	e := parseAPIError(body)
	switch {
	case status == http.StatusForbidden && e.Code == codeLicenseInactive:
		return &InactiveError{Reason: e.Reason}
	case status == http.StatusForbidden && e.Code == codeProductMismatch,
		status == http.StatusNotFound && e.Code == codeLicenseNotFound:
		return ErrInvalidKey
	case status == http.StatusNotFound && e.Code == codeDeviceNotActivated:
		return ErrNotActivated
	case status == http.StatusConflict && e.Code == codeDeviceLimitReached:
		return &DeviceLimitError{Devices: e.Devices}
	}
	return &APIError{Status: status, Code: e.Code, Message: e.Message}
}

// offlineClass reports whether an answer means "the service is not usable
// right now" (429 and 5xx): a stored lease is used instead.
func offlineClass(status int) bool {
	return status == http.StatusTooManyRequests || status >= 500
}
