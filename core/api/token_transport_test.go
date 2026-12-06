package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/oauth2"
)

// ctxSource answers TokenContext with its context's error, and counts the
// calls of each method.
type ctxSource struct{ plain, withCtx int }

func (s *ctxSource) Token() (*oauth2.Token, error) {
	s.plain++

	return &oauth2.Token{AccessToken: "plain"}, nil
}

func (s *ctxSource) TokenContext(ctx context.Context) (*oauth2.Token, error) {
	s.withCtx++
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return &oauth2.Token{AccessToken: "ctx"}, nil
}

func TestTokenTransportPassesRequestContext(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	src := &ctxSource{}
	rt := &tokenTransport{src: src, base: http.DefaultTransport}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got != "Bearer ctx" || src.plain != 0 || src.withCtx != 1 {
		t.Errorf("Authorization %q, Token %d, TokenContext %d", got, src.plain, src.withCtx)
	}
	if req.Header.Get("Authorization") != "" {
		t.Error("the caller's request was modified")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err = rt.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled request: err = %v, want context.Canceled", err)
	}
}

func TestTokenTransportPlainSource(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer srv.Close()

	rt := &tokenTransport{src: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "s"}), base: http.DefaultTransport}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got != "Bearer s" {
		t.Errorf("Authorization = %q", got)
	}
}
