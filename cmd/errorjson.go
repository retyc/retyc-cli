package cmd

import (
	"errors"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/errkind"
	"github.com/retyc/retyc-cli/core/service"
)

// errorJSON is what printError writes on stderr with --json. Error and Kind
// are always present; Status and Detail only when the error carries an API
// refusal (an *api.HTTPError in its chain), Code only when that refusal
// carries an X-Error-Code.
//
// Kind is the stable field a script branches on (see errorKind), and Code the
// API's own stable code, verbatim: Detail is the API's wording, which may
// change and may hold numbers.
type errorJSON struct {
	Error  string `json:"error"`
	Kind   string `json:"kind"`
	Status int    `json:"status,omitempty"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// The kinds of errorJSON: those of core/errkind, plus the CLI's own
// (lost_writes, needs_yes). A new kind is added at need; an existing one is
// never renamed nor given another meaning (doc/commands.md lists them).
const (
	kindAuthRequired     = errkind.AuthRequired
	kindConfig           = errkind.Config
	kindLostWrites       = "lost_writes"
	kindNeedsYes         = "needs_yes"
	kindRateLimited      = errkind.RateLimited
	kindStorageExceeded  = errkind.StorageExceeded
	kindPlanExceeded     = errkind.PlanExceeded
	kindCapacityTooSmall = errkind.CapacityTooSmall
	kindCapacityShrink   = errkind.CapacityShrink
	kindUnauthenticated  = errkind.Unauthenticated
	kindForbidden        = errkind.Forbidden
	kindNotFound         = errkind.NotFound
	kindGone             = errkind.Gone
	kindConflict         = errkind.Conflict
	kindLocked           = errkind.Locked
	kindInvalid          = errkind.Invalid
	kindCLITooOld        = errkind.CLITooOld
	kindAPIError         = errkind.APIError
	kindEnrollExpired    = errkind.EnrollExpired
	kindEnrollDenied     = errkind.EnrollDenied
	kindError            = errkind.Error
)

// newErrorJSON builds the JSON view of err.
func newErrorJSON(err error) errorJSON {
	v := errorJSON{Error: err.Error(), Kind: errorKind(err)}
	if httpErr, ok := errors.AsType[*api.HTTPError](err); ok {
		v.Status = httpErr.Status
		v.Code = httpErr.Code
		v.Detail = errkind.Detail(httpErr)
	}

	return v
}

// errorKind classifies err, first match wins. The order follows exitCode:
// a lost login (77) or a configuration error (78) is told before the writes
// lost with it (75), and a rate limit before the 429 it wraps. The CLI's own
// kinds rank between errkind.Lasting and the rest of errkind.Of.
func errorKind(err error) string {
	machine := config.MachineMode()
	if k := errkind.Lasting(err, machine); k != "" {
		return k
	}
	var lost lostWritesError
	switch {
	case errors.As(err, &lost):
		return kindLostWrites
	case errors.Is(err, service.ErrEnrollmentExpired):
		return kindEnrollExpired
	case errors.Is(err, errJSONNeedsYes):
		return kindNeedsYes
	}

	return errkind.Of(err, machine)
}
