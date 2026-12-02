package api

import (
	"net/http"
	"net/url"
	"strings"
)

// originTransport attaches the token to the requests sent to the API and to
// no other: the token is added by a transport, so net/http, which strips an
// Authorization header when a redirect leaves its host, would let it follow
// every redirect. A request to another host, another port or another scheme
// (an https API redirecting to http) still goes out, without token.
type originTransport struct {
	// origin is the scheme://host:port of the API, empty when its base URL
	// could not be parsed: every request then gets the token, as a request
	// built on such a base URL fails anyway.
	origin string
	// auth adds the token, plain does not; both end at the same base transport.
	auth  http.RoundTripper
	plain http.RoundTripper
}

func (t *originTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.origin == "" || originOf(req.URL) == t.origin {
		return t.auth.RoundTrip(req)
	}

	return t.plain.RoundTrip(req)
}

// originOf returns scheme://host:port in a canonical form (lower case, the
// default port of the scheme spelled out), empty for a URL without host.
func originOf(u *url.URL) string {
	if u == nil || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}

	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// baseOrigin is originOf for the base URL of a client.
func baseOrigin(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}

	return originOf(u)
}
