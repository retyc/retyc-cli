// Package errkind classifies the errors of the core into stable kinds: the
// "kind" field of the CLI's JSON errors (doc/commands.md), and what an
// importer branches on instead of parsing messages.
//
// A kind is never renamed nor given another meaning; a new one is added at
// need. Of does not read the environment: whether the process authenticates
// as a machine account is the caller's to say.
package errkind

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/auth"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/service"
	"github.com/retyc/retyc-cli/core/vfs"
)

// The kinds Of returns. The CLI adds its own (lost_writes, needs_yes).
const (
	AuthRequired     = "auth_required"
	Config           = "config"
	RateLimited      = "rate_limited"
	StorageExceeded  = "storage_exceeded"
	PlanExceeded     = "plan_exceeded"
	CapacityTooSmall = "capacity_too_small"
	CapacityShrink   = "capacity_shrink"
	Unauthenticated  = "unauthenticated"
	Forbidden        = "forbidden"
	NotFound         = "not_found"
	Gone             = "gone"
	Conflict         = "conflict"
	Locked           = "locked"
	Invalid          = "invalid"
	CLITooOld        = "cli_too_old"
	APIError         = "api_error"
	EnrollExpired    = "enrollment_expired"
	EnrollDenied     = "enrollment_denied"
	Error            = "error"
)

// The former detail texts of the storage refusals, read only when the
// refusal carries no code (an API that predates X-Error-Code).
const (
	capacityTooSmallMsg   = "Reserved storage capacity must be at least"
	capacityShrinkDetail  = "A reservation can only be enlarged"
	planExceededDetailPre = "Not enough storage left on"
)

// Of classifies err, first match wins: Lasting first, then the refusals of
// the API. machine tells whether the process authenticates as a machine
// account, whose 401 is a lost login (see MachineUnauthorized). nil is Error.
func Of(err error, machine bool) string {
	if k := Lasting(err, machine); k != "" {
		return k
	}
	if errors.Is(err, service.ErrEnrollmentExpired) {
		return EnrollExpired
	}

	return refusal(err)
}

// Lasting returns the kind of an error that the same process, restarted with
// the same environment, would meet again: a lost login (AuthRequired), a
// configuration error (Config), a plan without machine accounts (Forbidden),
// a denied enrollment (EnrollDenied). "" otherwise. It is the first step of
// Of, exported for a caller that ranks its own kinds right after it (the
// CLI's lost writes).
func Lasting(err error, machine bool) string {
	switch {
	case errors.Is(err, auth.ErrNoToken), errors.Is(err, auth.ErrNoRefreshToken),
		errors.Is(err, auth.ErrMachineRevoked), machine && MachineUnauthorized(err):
		return AuthRequired
	case errors.Is(err, config.ErrMachineConfig) && status(err) == http.StatusForbidden:
		// The plan of the organization has no machine accounts: told as the
		// refusal it is, though the CLI's exit code stays the configuration one.
		return Forbidden
	case errors.Is(err, config.ErrNoKeyPassphrase), errors.Is(err, service.ErrWrongKeyPassphrase),
		errors.Is(err, config.ErrEnvFile), errors.Is(err, config.ErrMachineConfig):
		return Config
	case errors.Is(err, service.ErrEnrollmentDenied):
		return EnrollDenied
	}

	return ""
}

// MachineUnauthorized reports whether err carries a 401 of the API. For a
// machine account it means the token is refused, which no login can fix: a
// lost login like a revoked account. Meaningless for a user account.
func MachineUnauthorized(err error) bool {
	return status(err) == http.StatusUnauthorized
}

// refusal classifies the refusals of the API and the local errors that are
// none of Lasting's.
func refusal(err error) string {
	st, code, detail := 0, "", ""
	if httpErr, ok := errors.AsType[*api.HTTPError](err); ok {
		st, code, detail = httpErr.Status, httpErr.Code, Detail(httpErr)
	}
	// The detail texts below are the fallback of a refusal without a code.
	legacy := code == ""
	switch {
	case errors.Is(err, api.ErrRateLimited):
		return RateLimited
	case errors.Is(err, vfs.ErrStorageExceeded), api.IsStorageExceeded(err):
		return StorageExceeded
	case code == api.CodeStoragePlanExceeded,
		legacy && st == http.StatusBadRequest && strings.HasPrefix(detail, planExceededDetailPre):
		return PlanExceeded
	case code == api.CodeStorageCapacityTooSmall, code == api.CodeRestoreCapacityTooSmall,
		legacy && st == http.StatusUnprocessableEntity && strings.Contains(detail, capacityTooSmallMsg):
		return CapacityTooSmall
	case code == api.CodeStorageCapacityShrink,
		legacy && st == http.StatusBadRequest && detail == capacityShrinkDetail:
		return CapacityShrink
	case st == http.StatusUnauthorized, errors.Is(err, vfs.ErrUnauthenticated):
		return Unauthenticated
	case st == http.StatusForbidden, errors.Is(err, vfs.ErrForbidden):
		return Forbidden
	case st == http.StatusNotFound, errors.Is(err, service.ErrDataroomDeleted):
		return NotFound
	case st == http.StatusGone:
		return Gone
	case st == http.StatusConflict:
		return Conflict
	case st == http.StatusLocked:
		return Locked
	case st == http.StatusUpgradeRequired:
		return CLITooOld
	case st == http.StatusBadRequest, st == http.StatusUnprocessableEntity:
		return Invalid
	case st != 0:
		return APIError
	}

	return Error
}

// status returns the status of the first *api.HTTPError in err's chain, 0
// when there is none.
func status(err error) int {
	if httpErr, ok := errors.AsType[*api.HTTPError](err); ok {
		return httpErr.Status
	}

	return 0
}

// Detail returns the detail of an API refusal: the "detail" string of its
// JSON body, or for a validation error (422, a list of {"loc", "msg",
// "type"}) the messages joined by "; ". "" when the body has neither.
func Detail(e *api.HTTPError) string {
	if d := e.Detail(); d != "" {
		return d
	}
	var payload struct {
		Detail []struct {
			Msg string `json:"msg"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(e.Body), &payload) != nil {
		return ""
	}
	msgs := make([]string, 0, len(payload.Detail))
	for _, d := range payload.Detail {
		if d.Msg != "" {
			msgs = append(msgs, d.Msg)
		}
	}

	return strings.Join(msgs, "; ")
}
