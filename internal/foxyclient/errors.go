package foxyclient

import (
	"errors"
	"fmt"
)

// FxaError carries the FxA errno (107 invalid parameter, 110 session revoked)
// and the HTTP status of a rejected control-plane call.
type FxaError struct {
	Errno  int
	Status int
	Msg    string
}

func (e *FxaError) Error() string {
	return fmt.Sprintf("fxa: HTTP %d errno %d: %s", e.Status, e.Errno, e.Msg)
}

// GuardianError is a non-auth, non-quota Guardian HTTP failure.
type GuardianError struct {
	Status int
	Msg    string
}

func (e *GuardianError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("guardian: HTTP %d: %s", e.Status, e.Msg)
	}
	return "guardian: " + e.Msg
}

// FastlyError reports an unsolvable Fastly client challenge.
type FastlyError struct{ Msg string }

func (e *FastlyError) Error() string { return "fastly: " + e.Msg }

// ProxyError reports an upstream tunnel failure.
type ProxyError struct{ Msg string }

func (e *ProxyError) Error() string { return "proxy: " + e.Msg }

var (
	errTokenInvalid  = errors.New("guardian rejected access token")
	errQuotaExceeded = errors.New("guardian proxy quota exceeded")
)
