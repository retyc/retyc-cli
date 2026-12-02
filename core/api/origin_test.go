package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// A redirect that leaves the API is followed, but the token stays behind.
func TestClient_RedirectToAnotherHostCarriesNoToken(t *testing.T) {
	var foreignAuth, foreignHits string
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignHits = r.URL.Path
		foreignAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer foreign.Close()

	var apiAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiAuth = r.Header.Get("Authorization")
		http.Redirect(w, r, foreign.URL+"/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	var dst map[string]any
	if err := newTestClient(srv).Get(t.Context(), "/thing", &dst); err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if apiAuth != "Bearer test-token" {
		t.Errorf("API got Authorization %q, want the token", apiAuth)
	}
	if foreignHits != "/elsewhere" {
		t.Fatalf("redirect not followed (foreign path %q)", foreignHits)
	}
	if foreignAuth != "" {
		t.Errorf("foreign host got Authorization %q, want none", foreignAuth)
	}
}

// A redirect inside the API keeps the token.
func TestClient_RedirectInsideAPIKeepsToken(t *testing.T) {
	var landedAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/new", http.StatusFound)
	})
	mux.HandleFunc("/new", func(w http.ResponseWriter, r *http.Request) {
		landedAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var dst map[string]any
	if err := newTestClient(srv).Get(t.Context(), "/old", &dst); err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if landedAuth != "Bearer test-token" {
		t.Errorf("Authorization after an internal redirect = %q, want the token", landedAuth)
	}
}

func TestOriginOf(t *testing.T) {
	tests := []struct {
		a, b string
		same bool
	}{
		{"https://api.example.com", "https://API.example.com:443/v1", true},
		{"http://localhost:8080", "http://localhost:8080/x", true},
		{"https://api.example.com", "http://api.example.com", false},
		{"https://api.example.com", "https://api.example.com:8443", false},
		{"https://api.example.com", "https://evil.example.com", false},
	}
	for _, tt := range tests {
		ua, _ := url.Parse(tt.a)
		ub, _ := url.Parse(tt.b)
		if got := originOf(ua) == originOf(ub); got != tt.same {
			t.Errorf("same origin(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.same)
		}
	}
	if got := baseOrigin("::not a url"); got != "" {
		t.Errorf("baseOrigin of an invalid URL = %q, want empty", got)
	}
}

// A base URL in plain http is refused before anything is sent, unless it is
// this machine or TLS checks are off (--insecure, development builds).
func TestClient_RefusesPlainHTTP(t *testing.T) {
	var dst map[string]any

	c := New("http://api.example.test", "retyc-test/1.0", staticTokenSource(), false, false)
	if err := c.Get(t.Context(), "/thing", &dst); !errors.Is(err, ErrPlainHTTP) {
		t.Fatalf("Get() over http error = %v, want ErrPlainHTTP", err)
	}

	// With insecure, the request is attempted: the error is the network's.
	c = New("http://api.example.test", "retyc-test/1.0", staticTokenSource(), true, false)
	if err := c.Get(t.Context(), "/thing", &dst); err == nil || errors.Is(err, ErrPlainHTTP) {
		t.Fatalf("Get() over http with insecure error = %v, want a network error", err)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": false, "Localhost": false, "127.0.0.1": true, "127.8.9.1": true, "::1": true,
		"api.example.com": false, "10.0.0.1": false, "localhost.example.com": false, "": false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// The hosts allowed over plain http are exactly those a proxy of the
// environment never sees: an exception that went through a proxy would leave
// this machine in the clear.
func TestIsLoopbackHost_NeverProxied(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	t.Setenv("NO_PROXY", "")

	proxyOf := func(host string) (*http.Request, *url.URL) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := http.ProxyFromEnvironment(req)
		if err != nil {
			t.Fatal(err)
		}

		return req, proxy
	}
	// net/http reads the proxy settings once per process: when an earlier
	// test made it read them, the variables above come too late.
	if _, proxy := proxyOf("api.example.com"); proxy == nil {
		t.Skip("proxy settings already read by this process")
	}

	for _, host := range []string{"localhost", "LOCALHOST", "Localhost", "127.0.0.1", "[::1]"} {
		req, proxy := proxyOf(host)
		if isLoopbackHost(req.URL.Hostname()) && proxy != nil {
			t.Errorf("%s is allowed over plain http but goes through the proxy %s", host, proxy)
		}
	}
}
