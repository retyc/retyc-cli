package errkind

import (
	"errors"
	"fmt"
	"testing"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/auth"
	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/service"
	"github.com/retyc/retyc-cli/core/vfs"
)

func TestOf(t *testing.T) {
	refusal := func(status int, body string) error {
		return fmt.Errorf("doing it: %w", &api.HTTPError{Status: status, Body: body})
	}
	coded := func(status int, code, body string) error {
		return fmt.Errorf("doing it: %w", &api.HTTPError{Status: status, Code: code, Body: body})
	}
	detail := func(d string) string { return `{"detail":"` + d + `"}` }
	tooSmall := `{"detail":[{"loc":["body","storage_capacity"],` +
		`"msg":"Value error, Reserved storage capacity must be at least 21474836480 bytes","type":"value_error"}]}`
	cases := []struct {
		name    string
		err     error
		machine bool
		want    string
	}{
		{"nil", nil, false, Error},
		{"no token", fmt.Errorf("x: %w", auth.ErrNoToken), false, AuthRequired},
		{"no refresh token", auth.ErrNoRefreshToken, false, AuthRequired},
		{"machine revoked", fmt.Errorf("x: %w", auth.ErrMachineRevoked), false, AuthRequired},
		{"machine 401", refusal(401, ``), true, AuthRequired},
		{"user 401", refusal(401, ``), false, Unauthenticated},
		{"machine 403", refusal(403, ``), true, Forbidden},
		{
			"plan without machines", fmt.Errorf("%w: %w", config.ErrMachineConfig, &api.HTTPError{Status: 403}),
			false, Forbidden,
		},
		{"machine config", fmt.Errorf("%w: bad", config.ErrMachineConfig), false, Config},
		{"passphrase", config.ErrNoKeyPassphrase, false, Config},
		{"wrong passphrase", service.ErrWrongKeyPassphrase, false, Config},
		{"env file", config.ErrEnvFile, false, Config},
		{"login before config", errors.Join(config.ErrEnvFile, auth.ErrNoToken), false, AuthRequired},
		{"denied", service.ErrEnrollmentDenied, false, EnrollDenied},
		{"expired", service.ErrEnrollmentExpired, false, EnrollExpired},
		{"rate limit", &api.RateLimitError{Last: &api.HTTPError{Status: 429}}, false, RateLimited},
		{"vfs storage", fmt.Errorf("x: %w", vfs.ErrStorageExceeded), false, StorageExceeded},
		{"vfs forbidden", fmt.Errorf("x: %w", vfs.ErrForbidden), false, Forbidden},
		{"vfs unauthenticated", fmt.Errorf("x: %w", vfs.ErrUnauthenticated), false, Unauthenticated},
		{"storage", refusal(400, detail("File size 9 exceeds maximum allowed storage size 8")), false, StorageExceeded},
		{"plan", refusal(400, detail("Not enough storage left on the owner's plan for this capacity")), false, PlanExceeded},
		{"too small", refusal(422, tooSmall), false, CapacityTooSmall},
		{"shrink", refusal(400, `{"detail":"A reservation can only be enlarged"}`), false, CapacityShrink},
		{"401", refusal(401, ``), false, Unauthenticated},
		{"403", refusal(403, `{"detail":"Add version not allowed"}`), false, Forbidden},
		{"404", refusal(404, ``), false, NotFound},
		{"410", refusal(410, ``), false, Gone},
		{"deleted storage space", fmt.Errorf("opening: %w", service.ErrDataroomDeleted), false, NotFound},
		{"409", refusal(409, ``), false, Conflict},
		{"423", refusal(423, ``), false, Locked},
		{"426", refusal(426, `{"detail":"Retyc CLI version could not be determined"}`), false, CLITooOld},
		{"other 400", refusal(400, `{"detail":"Maximum number of versions reached (5)"}`), false, Invalid},
		{"422", refusal(422, `{"detail":[{"msg":"a"}]}`), false, Invalid},
		{"500", refusal(500, `oops`), false, APIError},
		{"plain", errors.New("boom"), false, Error},
		{"storage code", coded(400, api.CodeStorageExceeded, detail("Not enough storage")), false, StorageExceeded},
		{"plan code", coded(400, api.CodeStoragePlanExceeded, detail("Not enough room")), false, PlanExceeded},
		{"too small code", coded(400, api.CodeStorageCapacityTooSmall, detail("Too small")), false, CapacityTooSmall},
		{"shrink code", coded(400, api.CodeStorageCapacityShrink, detail("Only larger")), false, CapacityShrink},
		{"other code, former plan text", coded(400, api.CodeVersionsLimit,
			detail("Not enough storage left on the owner's plan")), false, Invalid},
		{"other code, former shrink text", coded(400, api.CodeVersionsLimit,
			detail("A reservation can only be enlarged")), false, Invalid},
		{"404 with code", coded(404, api.CodeDataroomNotFound, detail("Gone")), false, NotFound},
	}
	for _, c := range cases {
		if got := Of(c.err, c.machine); got != c.want {
			t.Errorf("%s: Of = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestLasting(t *testing.T) {
	if got := Lasting(&api.HTTPError{Status: 404}, false); got != "" {
		t.Errorf("Lasting(404) = %q, want \"\"", got)
	}
	if got := Lasting(service.ErrEnrollmentExpired, false); got != "" {
		t.Errorf("an expired enrollment is not lasting: %q", got)
	}
	if got := Lasting(&api.HTTPError{Status: 401}, true); got != AuthRequired {
		t.Errorf("Lasting(machine 401) = %q, want %q", got, AuthRequired)
	}
}

func TestDetail(t *testing.T) {
	for body, want := range map[string]string{
		`{"detail":"plain"}`:                    "plain",
		`{"detail":[{"msg":"a"},{"msg":"b"}]}`:  "a; b",
		`{"detail":[{"msg":""},{"loc":["x"]}]}`: "",
		`not json`:                              "",
	} {
		if got := Detail(&api.HTTPError{Status: 422, Body: body}); got != want {
			t.Errorf("Detail(%s) = %q, want %q", body, got, want)
		}
	}
}
