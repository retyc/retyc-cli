// Login/OIDC configuration.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/retyc/retyc-cli/core/config"
)

// publicLoginConfig is the response from POST /login/config/public.
type publicLoginConfig struct {
	Issuer   string   `json:"issuer"`
	ClientID string   `json:"client_id"`
	Scopes   []string `json:"scopes"`
}

// oidcDiscovery holds the relevant fields from the OIDC discovery document.
type oidcDiscovery struct {
	Issuer                      string `json:"issuer"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
	EndSessionEndpoint          string `json:"end_session_endpoint"`
}

// loginBodyMax bounds the login configuration and the discovery document, a
// few kilobytes each.
const loginBodyMax = 1 << 20

// ErrOIDCDiscovery is returned for an OIDC discovery document that cannot be
// trusted with a login.
var ErrOIDCDiscovery = errors.New("invalid OIDC discovery document")

// FetchOIDCConfig retrieves the public OIDC configuration from POST /login/config/public
// and completes it with endpoint URLs from the OIDC discovery document.
// No authentication is required.
func FetchOIDCConfig(ctx context.Context, baseURL string, httpClient *http.Client) (*config.OIDCConfig, error) {
	// Step 1: retrieve issuer, client_id and scopes from the API.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/login/config/public", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching public login config: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, errorBodyMax))
		if readErr != nil {
			return nil, fmt.Errorf("public login config: API error %d (could not read body: %w)", resp.StatusCode, readErr)
		}

		return nil, fmt.Errorf("public login config: API error %d: %s", resp.StatusCode, string(body))
	}

	var pub publicLoginConfig
	if err := json.NewDecoder(io.LimitReader(resp.Body, loginBodyMax)).Decode(&pub); err != nil {
		return nil, fmt.Errorf("decoding public login config: %w", err)
	}

	// Step 2: complete with device_authorization_endpoint and token_endpoint
	// from the standard OIDC discovery document.
	discoveryURL := strings.TrimRight(pub.Issuer, "/") + "/.well-known/openid-configuration"
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, err
	}

	resp2, err := httpClient.Do(req2)
	if err != nil {
		return nil, fmt.Errorf("fetching OIDC discovery: %w", err)
	}
	defer resp2.Body.Close() //nolint:errcheck

	if resp2.StatusCode < 200 || resp2.StatusCode >= 300 {
		body, readErr := io.ReadAll(io.LimitReader(resp2.Body, errorBodyMax))
		if readErr != nil {
			return nil, fmt.Errorf("OIDC discovery: API error %d (could not read body: %w)", resp2.StatusCode, readErr)
		}

		return nil, fmt.Errorf("OIDC discovery: API error %d: %s", resp2.StatusCode, string(body))
	}

	var disc oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp2.Body, loginBodyMax)).Decode(&disc); err != nil {
		return nil, fmt.Errorf("decoding OIDC discovery: %w", err)
	}

	// OpenID Connect Discovery, section 4.3: the document must be the one of
	// the issuer it was asked for. Its endpoints receive the refresh token.
	if strings.TrimRight(disc.Issuer, "/") != strings.TrimRight(pub.Issuer, "/") {
		return nil, fmt.Errorf("%w: the document is the one of another issuer", ErrOIDCDiscovery)
	}

	return &config.OIDCConfig{
		Issuer:        pub.Issuer,
		ClientID:      pub.ClientID,
		Scopes:        pub.Scopes,
		DeviceAuthURL: disc.DeviceAuthorizationEndpoint,
		TokenURL:      disc.TokenEndpoint,
		EndSessionURL: disc.EndSessionEndpoint,
	}, nil
}
