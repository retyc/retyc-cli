package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/oauth2"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/auth"
	"github.com/retyc/retyc-cli/core/config"
)

// MachineStatus is the answer of MachineAuthStatus. No json tags: callers
// render their own view.
type MachineStatus struct {
	// Refused: the identity provider or the API refuses the account
	// (disabled or deleted). A status, not an error: only an administrator
	// can fix it.
	Refused bool
	// RefusedBy says who refused, when Refused: RefusedByIDP or RefusedByAPI.
	// After a refusal of the API, a fresh token may still be accepted; the
	// identity provider's is final.
	RefusedBy string
	// Expiry of the access token, when not Refused.
	Expiry time.Time
}

// The values of MachineStatus.RefusedBy.
const (
	RefusedByIDP = "idp"
	RefusedByAPI = "api"
)

// MachineAuthStatus checks the machine account m: src (its token source,
// see auth.NewMachineTokenSource) must hand out a token, and the API's
// active key, fetched through client (built on src), must be the one of m's
// AGE key. A refusal of the identity provider (auth.ErrMachineRevoked) or a
// 401 of the API is Refused (see RefusedBy); a key mismatch is an error wrapping
// config.ErrMachineConfig and ErrAgeKeyMismatch. src's TokenContext, when it
// has one, is called with ctx.
func MachineAuthStatus(
	ctx context.Context, client *api.Client, src oauth2.TokenSource, m *config.MachineIdentity,
) (MachineStatus, error) {
	var tok *oauth2.Token
	var err error
	if cs, ok := src.(api.ContextTokenSource); ok {
		tok, err = cs.TokenContext(ctx)
	} else {
		tok, err = src.Token()
	}
	if err != nil {
		if errors.Is(err, auth.ErrMachineRevoked) {
			return MachineStatus{Refused: true, RefusedBy: RefusedByIDP}, nil
		}

		return MachineStatus{}, err
	}

	userKey, err := client.GetActiveKey(ctx)
	if errors.Is(err, auth.ErrMachineRevoked) {
		// The client asked src again on the way (a token renewed during 429
		// retries, or after Expire) and the identity provider refused it.
		return MachineStatus{Refused: true, RefusedBy: RefusedByIDP}, nil
	}
	if httpErr, ok := errors.AsType[*api.HTTPError](err); ok && httpErr.Status == http.StatusUnauthorized {
		// A token was issued but the API refuses the account (disabled).
		return MachineStatus{Refused: true, RefusedBy: RefusedByAPI}, nil
	}
	if err != nil {
		return MachineStatus{}, fmt.Errorf("fetching active key: %w", err)
	}
	if _, err := MachineIdentity(ctx, m, userKey); err != nil {
		return MachineStatus{}, err
	}

	return MachineStatus{Expiry: tok.Expiry}, nil
}
