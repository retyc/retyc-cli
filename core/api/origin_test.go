package api

import (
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
