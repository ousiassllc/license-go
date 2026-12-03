package license

import (
	"strings"
	"time"
)

// Values of State.Reason.
const (
	ReasonOK             = "ok"
	ReasonNotActivated   = "not_activated"
	ReasonInactive       = "inactive"
	ReasonOfflineExpired = "offline_expired"
	ReasonClockRollback  = "clock_rollback"
	ReasonInvalidLease   = "invalid_lease"
)

// State is the license state. It is a plain value with JSON tags, so it can be
// passed straight through a Wails binding.
type State struct {
	Valid bool `json:"valid"`
	// Reason is one of the Reason* constants.
	Reason string `json:"reason"`
	// InactiveReason is error.reason of the API when Reason is "inactive"
	// (canceled / unpaid / revoked / unassigned / expired ...).
	InactiveReason  string `json:"inactiveReason"`
	Plan            string `json:"plan"`
	PrioritySupport bool   `json:"prioritySupport"`
	MaxDevices      int    `json:"maxDevices"`
	// Offline is true when the state was judged from the stored lease because
	// the server could not be asked.
	Offline        bool      `json:"offline"`
	LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
	// Warning is "" or "payment_past_due".
	Warning   string `json:"warning"`
	MaskedKey string `json:"maskedKey"`
	// LicenseeType is "personal" or "organization" (the last value the server
	// reported, also while offline).
	LicenseeType string `json:"licenseeType"`
	// OrganizationName is the organization of a seat.
	OrganizationName string `json:"organizationName"`
}

// maskKey shows the prefix and the first four characters of the first group,
// e.g. "OUS-7K3Q-…".
func maskKey(key string) string {
	if key == "" {
		return ""
	}
	parts := strings.Split(key, "-")
	if len(parts) < 2 || len(parts[1]) < 4 {
		return "…"
	}
	return parts[0] + "-" + parts[1][:4] + "-…"
}
