package api

import (
	"context"
	"net/http"

	"golang.org/x/oauth2"
)

// ContextTokenSource is a token source that also takes the caller's context
// (auth.MachineTokenSource). The client asks it with the context of each
// request, so a request canceled while its token is being fetched stops
// waiting for it.
type ContextTokenSource interface {
	oauth2.TokenSource
	TokenContext(ctx context.Context) (*oauth2.Token, error)
}

// tokenTransport attaches the bearer token of src to every request, as
// oauth2.Transport does, but asks a ContextTokenSource with the request's
// context.
type tokenTransport struct {
	src  oauth2.TokenSource
	base http.RoundTripper
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var tok *oauth2.Token
	var err error
	if cs, ok := t.src.(ContextTokenSource); ok {
		tok, err = cs.TokenContext(req.Context())
	} else {
		tok, err = t.src.Token()
	}
	if err != nil {
		// A RoundTripper must close the body, even on error.
		if req.Body != nil {
			_ = req.Body.Close()
		}

		return nil, err
	}
	req2 := req.Clone(req.Context())
	tok.SetAuthHeader(req2)

	return t.base.RoundTrip(req2)
}
