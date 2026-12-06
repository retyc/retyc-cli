package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/oauth2"

	"github.com/retyc/retyc-cli/core/api"
	"github.com/retyc/retyc-cli/core/auth"
)

type revokedSource struct{}

func (revokedSource) Token() (*oauth2.Token, error) {
	return nil, fmt.Errorf("machine token request: %w", auth.ErrMachineRevoked)
}

func TestMachineAuthStatusRefusedBy(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	src := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"})
	client := api.New(srv.URL, "test", src, true)
	st, err := MachineAuthStatus(context.Background(), client, src, nil)
	if err != nil || !st.Refused || st.RefusedBy != RefusedByAPI {
		t.Errorf("API 401: %+v, %v", st, err)
	}

	client = api.New(srv.URL, "test", revokedSource{}, true)
	calls = 0
	st, err = MachineAuthStatus(context.Background(), client, revokedSource{}, nil)
	if err != nil || !st.Refused || st.RefusedBy != RefusedByIDP || calls != 0 {
		t.Errorf("IdP refusal: %+v, %v, %d API calls", st, err, calls)
	}
}

// revokedAfterFirst hands a token once, then is refused by the identity
// provider: the client's own request for a token fails.
type revokedAfterFirst struct{ calls int }

func (s *revokedAfterFirst) Token() (*oauth2.Token, error) {
	s.calls++
	if s.calls == 1 {
		return &oauth2.Token{AccessToken: "t"}, nil
	}

	return revokedSource{}.Token()
}

func TestMachineAuthStatusRevokedDuringAPICall(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	src := &revokedAfterFirst{}
	client := api.New(srv.URL, "test", src, true)
	st, err := MachineAuthStatus(context.Background(), client, src, nil)
	if err != nil || !st.Refused || st.RefusedBy != RefusedByIDP || calls != 0 {
		t.Errorf("revoked on the API call: %+v, %v, %d API calls", st, err, calls)
	}
}
