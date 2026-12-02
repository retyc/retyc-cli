package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// A response longer than the trace shows is not buffered by it: the trace
// says so, and the caller still reads the whole body, under its own bound.
func TestDebugTransport_DoesNotBufferOversizedBody(t *testing.T) {
	const size = debugBodyMax + 4096
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", size))
	}))
	defer srv.Close()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	client := &http.Client{Transport: &debugTransport{wrapped: http.DefaultTransport}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, reqErr := client.Do(req)
	os.Stderr = orig
	_ = w.Close()
	trace, _ := io.ReadAll(r)
	if reqErr != nil {
		t.Fatal(reqErr)
	}
	defer resp.Body.Close() //nolint:errcheck

	if _, ok := resp.Body.(*prefixedBody); !ok {
		t.Errorf("body = %T, want the start read for the trace followed by the live body", resp.Body)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != size {
		t.Errorf("the caller read %d bytes, want all %d", len(body), size)
	}
	if !strings.Contains(string(trace), "not shown") || strings.Contains(string(trace), "xxxx") {
		t.Errorf("trace of an oversized body = %.200q, want a notice and no body", trace)
	}
}
