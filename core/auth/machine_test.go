package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/retyc/retyc-cli/core/config"
	"github.com/retyc/retyc-cli/core/crypto"
	"github.com/retyc/retyc-cli/core/machinekey"
)

const testClientID = "machine-abc"

// newTestMachineSource writes a fresh signing key and returns a source posting
// to handler, with a controllable clock.
func newTestMachineSource(t *testing.T, handler http.HandlerFunc) (*MachineTokenSource, *httptest.Server, *time.Time) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	key, err := machinekey.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pemData, err := machinekey.MarshalSigningKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ageKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	id, err := config.NewMachineIdentity(testClientID, srv.URL, pemData, []byte(ageKey.String()))
	if err != nil {
		t.Fatal(err)
	}

	src := NewMachineTokenSource(id, srv.Client())
	clock := time.Unix(1_800_000_000, 0)
	src.now = func() time.Time { return clock }

	return src, srv, &clock
}

func okHandler(count *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at-secret","token_type":"Bearer","expires_in":300}`))
	}
}

func TestMachineTokenRequest(t *testing.T) {
	var form map[string][]string
	var srvURL string
	src, srv, clock := newTestMachineSource(t, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		_ = r.ParseForm()
		form = r.PostForm
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer","expires_in":300}`))
	})
	srvURL = srv.URL

	tok, err := src.Token()
	if err != nil {
		t.Fatal(err)
	}
	if got := form["grant_type"]; len(got) != 1 || got[0] != "client_credentials" {
		t.Errorf("grant_type = %v", got)
	}
	if got := form["client_assertion_type"]; len(got) != 1 ||
		got[0] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Errorf("client_assertion_type = %v", got)
	}
	parts := strings.Split(form["client_assertion"][0], ".")
	if len(parts) != 3 {
		t.Fatalf("assertion has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != srvURL || claims["iss"] != testClientID || claims["sub"] != testClientID {
		t.Errorf("claims = %v", claims)
	}
	if want := clock.Add(300 * time.Second); !tok.Expiry.Equal(want) {
		t.Errorf("expiry = %v, want %v", tok.Expiry, want)
	}
	if tok.AccessToken != "at" {
		t.Errorf("access token = %q", tok.AccessToken)
	}
}

func TestMachineTokenCached(t *testing.T) {
	var n atomic.Int32
	src, _, clock := newTestMachineSource(t, okHandler(&n))

	for range 2 {
		if _, err := src.Token(); err != nil {
			t.Fatal(err)
		}
	}
	if n.Load() != 1 {
		t.Fatalf("requests = %d, want 1", n.Load())
	}
	*clock = clock.Add(280 * time.Second)
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 2 {
		t.Fatalf("requests = %d after 280s, want 2", n.Load())
	}
	src.Expire()
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 3 {
		t.Fatalf("requests = %d after Expire, want 3", n.Load())
	}
}

func TestMachineTokenRevoked(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized} {
		for _, code := range []string{"invalid_client", "unauthorized_client", "invalid_grant"} {
			src, _, _ := newTestMachineSource(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"` + code + `","error_description":"nope"}`))
			})
			_, err := src.Token()
			if !errors.Is(err, ErrMachineRevoked) {
				t.Errorf("%d %s: not ErrMachineRevoked: %v", status, code, err)
			}
			if !IsPermanent(err) {
				t.Errorf("%d %s: not permanent", status, code)
			}
		}
	}
}

func TestMachineTokenOtherClientError(t *testing.T) {
	src, _, _ := newTestMachineSource(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
	})
	_, err := src.Token()
	if errors.Is(err, ErrMachineRevoked) || !IsPermanent(err) {
		t.Errorf("err = %v, want permanent non-revoked", err)
	}
}

func TestMachineTokenTransient(t *testing.T) {
	src, _, _ := newTestMachineSource(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	_, err := src.Token()
	if err == nil || errors.Is(err, ErrMachineRevoked) || IsPermanent(err) {
		t.Errorf("503: err = %v", err)
	}

	src, srv, _ := newTestMachineSource(t, nil)
	srv.Close()
	_, err = src.Token()
	if err == nil || errors.Is(err, ErrMachineRevoked) || IsPermanent(err) {
		t.Errorf("network: err = %v", err)
	}
}

func TestMachineTokenNoSecretInError(t *testing.T) {
	var assertion string
	src, _, _ := newTestMachineSource(t, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		_ = r.ParseForm()
		assertion = r.PostForm.Get("client_assertion")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"bad"}`))
	})
	_, err := src.Token()
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), assertion) || strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Errorf("error leaks a secret: %v", err)
	}
}

// An answer without expires_in still gets a 300 s expiry, so the token is
// cached.
func TestMachineTokenDefaultLifetime(t *testing.T) {
	var n atomic.Int32
	src, _, clock := newTestMachineSource(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer"}`))
	})
	tok, err := src.Token()
	if err != nil {
		t.Fatal(err)
	}
	if want := clock.Add(machineDefaultLifetime); !tok.Expiry.Equal(want) {
		t.Errorf("expiry = %v, want %v", tok.Expiry, want)
	}
	if _, err := src.Token(); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 1 {
		t.Errorf("requests = %d, want 1", n.Load())
	}
}

func TestMachineTokenContext(t *testing.T) {
	var count atomic.Int32
	src, _, _ := newTestMachineSource(t, okHandler(&count))

	// A canceled context stops the request it would start.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := src.TokenContext(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: err = %v, want context.Canceled", err)
	}

	tok, err := src.TokenContext(context.Background())
	if err != nil || tok.AccessToken != "at-secret" {
		t.Fatalf("TokenContext = %v, %v", tok, err)
	}
	// A cached token is answered whatever the context.
	if tok, err := src.TokenContext(ctx); err != nil || tok.AccessToken != "at-secret" || count.Load() != 1 {
		t.Errorf("cached: %v, %v, %d requests", tok, err, count.Load())
	}
}

// A caller that waits on another one's request gets its token, whatever its
// own context: the request is not its to cancel.
func TestMachineTokenContextWaiter(t *testing.T) {
	var count atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	src, _, _ := newTestMachineSource(t, func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) == 1 {
			close(entered)
			<-release
		}
		okHandler(&atomic.Int32{})(w, r)
	})

	first := make(chan error, 1)
	go func() {
		_, err := src.TokenContext(context.Background())
		first <- err
	}()
	<-entered // the first caller holds the source's mutex

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	waiter := make(chan error, 1)
	go func() {
		tok, err := src.TokenContext(ctx)
		if err == nil && tok.AccessToken != "at-secret" {
			err = errors.New("unexpected token " + tok.AccessToken)
		}
		waiter <- err
	}()
	close(release)

	if err := <-first; err != nil {
		t.Fatalf("first caller: %v", err)
	}
	if err := <-waiter; err != nil {
		t.Errorf("waiter with a canceled context: %v", err)
	}
	if n := count.Load(); n != 1 {
		t.Errorf("%d token requests, want 1", n)
	}
}
