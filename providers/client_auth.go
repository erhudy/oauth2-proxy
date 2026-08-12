package providers

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/logger"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/requests"
	"golang.org/x/oauth2"
)

// clientAssertionTypeJWTBearer is the RFC 7523 JWT bearer assertion type.
const clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// UsesClientAssertion reports whether this provider authenticates to the token
// endpoint with a JWT assertion rather than a client secret.
func (p *ProviderData) UsesClientAssertion() bool {
	return p.ClientAssertionFile != "" || p.PrivateKeyJWTSigner != nil
}

// GetClientAssertion returns the JWT used as the token request client assertion.
//
// With private_key_jwt a fresh assertion is signed for every call, so each one
// carries a unique jti and is only ever presented once. Otherwise the assertion
// is read from file on each call, so externally rotated projected tokens are
// used before the provider rejects an expired assertion.
func (p *ProviderData) GetClientAssertion() (string, error) {
	if p.PrivateKeyJWTSigner != nil {
		return p.PrivateKeyJWTSigner.Sign()
	}

	assertion, err := os.ReadFile(p.ClientAssertionFile) // #nosec G304
	if err != nil {
		logger.Errorf("error reading client assertion file %s: %v", p.ClientAssertionFile, err)
		return "", errors.New("could not read client assertion file")
	}

	return strings.TrimSpace(string(assertion)), nil
}

// privateKeyJWTSigner signs the JWT client assertions used by the
// private_key_jwt client authentication method.
//
// It is immutable once built, so Sign is safe for concurrent use.
type privateKeyJWTSigner struct {
	clientID      string
	key           crypto.PrivateKey
	signingMethod jwt.SigningMethod
	keyID         string
	expire        time.Duration
	audience      string
}

// newPrivateKeyJWTSigner builds the assertion signer from its configuration.
//
// The key is parsed up front so a bad key or an algorithm that does not match
// it fails at startup rather than at the first login. audience is the default
// 'aud' claim, normally the token endpoint URL, and is overridden by
// opts.Audience when set.
func newPrivateKeyJWTSigner(clientID, audience string, opts options.PrivateKeyJWTOptions) (*privateKeyJWTSigner, error) {
	algorithm := opts.SigningAlgorithm
	if algorithm == "" {
		algorithm = options.DefaultPrivateKeyJWTSigningAlgorithm
	}

	keyType, ok := options.PrivateKeyJWTSigningAlgorithms[algorithm]
	if !ok {
		return nil, fmt.Errorf("unsupported private key JWT signing algorithm: %q", algorithm)
	}

	signingMethod := jwt.GetSigningMethod(algorithm)
	if signingMethod == nil {
		return nil, fmt.Errorf("unsupported private key JWT signing algorithm: %q", algorithm)
	}

	keyData, err := privateKeyJWTKeyData(opts)
	if err != nil {
		return nil, err
	}

	key, err := parsePrivateKey(keyData, keyType)
	if err != nil {
		return nil, err
	}

	expire := opts.Expire
	if expire == 0 {
		expire = options.DefaultPrivateKeyJWTExpire
	}

	if opts.Audience != "" {
		audience = opts.Audience
	}

	return &privateKeyJWTSigner{
		clientID:      clientID,
		key:           key,
		signingMethod: signingMethod,
		keyID:         opts.KeyID,
		expire:        expire,
		audience:      audience,
	}, nil
}

// privateKeyJWTKeyData returns the PEM bytes of the signing key, which may be
// given inline or as a path, but not both.
func privateKeyJWTKeyData(opts options.PrivateKeyJWTOptions) ([]byte, error) {
	switch {
	case opts.Key != "" && opts.KeyFile != "":
		return nil, errors.New("cannot set both private-key-jwt-key and private-key-jwt-key-file")
	case opts.Key != "":
		return []byte(opts.Key), nil
	case opts.KeyFile != "":
		keyData, err := os.ReadFile(opts.KeyFile) // #nosec G304
		if err != nil {
			return nil, fmt.Errorf("could not read private key file: %s", opts.KeyFile)
		}
		return keyData, nil
	default:
		return nil, errors.New("private_key_jwt requires a private key for signing client assertions")
	}
}

// parsePrivateKey parses a PEM encoded private key of the given type.
func parsePrivateKey(keyData []byte, keyType string) (crypto.PrivateKey, error) {
	switch keyType {
	case options.PrivateKeyTypeRSA:
		key, err := jwt.ParseRSAPrivateKeyFromPEM(keyData)
		if err != nil {
			return nil, fmt.Errorf("could not parse RSA private key from PEM: %v", err)
		}
		return key, nil
	case options.PrivateKeyTypeECDSA:
		key, err := jwt.ParseECPrivateKeyFromPEM(keyData)
		if err != nil {
			return nil, fmt.Errorf("could not parse ECDSA private key from PEM: %v", err)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported private key type: %q", keyType)
	}
}

// Sign returns a newly signed JWT client assertion.
//
// A fresh jti is generated for every assertion. Providers that enforce
// single-use assertions, such as Okta, reject a jti they have already seen.
func (s *privateKeyJWTSigner) Sign() (string, error) {
	jti, err := newJTI()
	if err != nil {
		return "", err
	}

	now := time.Now()
	claims := &jwt.RegisteredClaims{
		Issuer:    s.clientID,
		Subject:   s.clientID,
		Audience:  jwt.ClaimStrings{s.audience},
		ID:        jti,
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(s.expire)),
	}

	token := jwt.NewWithClaims(s.signingMethod, claims)
	if s.keyID != "" {
		token.Header["kid"] = s.keyID
	}

	assertion, err := token.SignedString(s.key)
	if err != nil {
		return "", fmt.Errorf("could not sign client assertion: %v", err)
	}

	return assertion, nil
}

// newJTI returns a random identifier for the assertion's jti claim.
func newJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("could not generate client assertion ID: %v", err)
	}

	return base64.RawURLEncoding.EncodeToString(b), nil
}

// tokenEndpointConfig builds the oauth2.Config used for token endpoint
// requests, applying whichever client authentication method is configured.
func (p *ProviderData) tokenEndpointConfig(redirectURL string) (*oauth2.Config, error) {
	c := &oauth2.Config{
		ClientID: p.ClientID,
		Endpoint: oauth2.Endpoint{
			TokenURL: p.RedeemURL.String(),
		},
		RedirectURL: redirectURL,
	}

	if p.UsesClientAssertion() {
		// Avoid AuthStyleAutoDetect probing Basic auth with an empty secret.
		c.Endpoint.AuthStyle = oauth2.AuthStyleInParams
		return c, nil
	}

	clientSecret, err := p.GetClientSecret()
	if err != nil {
		return nil, err
	}
	c.ClientSecret = clientSecret

	return c, nil
}

// clientAuthCodeOptions returns the extra token request parameters needed to
// authenticate this client when redeeming a code with oauth2.Config.Exchange.
// It returns no options when a client secret is used, as oauth2.Config carries
// the secret itself.
func (p *ProviderData) clientAuthCodeOptions() ([]oauth2.AuthCodeOption, error) {
	if !p.UsesClientAssertion() {
		return nil, nil
	}

	assertion, err := p.GetClientAssertion()
	if err != nil {
		return nil, err
	}

	return []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("client_assertion_type", clientAssertionTypeJWTBearer),
		oauth2.SetAuthURLParam("client_assertion", assertion),
	}, nil
}

// refreshToken exchanges a refresh token for a new token, applying whichever
// client authentication method is configured.
func (p *ProviderData) refreshToken(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	if p.UsesClientAssertion() {
		return p.refreshTokenWithClientAssertion(ctx, refreshToken)
	}

	c, err := p.tokenEndpointConfig("")
	if err != nil {
		return nil, err
	}

	t := &oauth2.Token{
		RefreshToken: refreshToken,
		Expiry:       time.Now().Add(-time.Hour),
	}
	token, err := c.TokenSource(ctx, t).Token()
	if err != nil {
		return nil, fmt.Errorf("failed to get token: %v", err)
	}

	return token, nil
}

// refreshTokenWithClientAssertion exchanges a refresh token for a new token,
// authenticating with a client assertion.
//
// oauth2.Config.TokenSource offers no way to add parameters to the refresh
// request, so the request is built here instead.
func (p *ProviderData) refreshTokenWithClientAssertion(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	assertion, err := p.GetClientAssertion()
	if err != nil {
		return nil, err
	}

	params := url.Values{}
	params.Add("client_id", p.ClientID)
	params.Add("client_assertion", assertion)
	params.Add("client_assertion_type", clientAssertionTypeJWTBearer)
	params.Add("refresh_token", refreshToken)
	params.Add("grant_type", "refresh_token")

	return p.requestToken(ctx, params)
}

// requestToken posts params to the token endpoint and builds an oauth2.Token
// from the response.
func (p *ProviderData) requestToken(ctx context.Context, params url.Values) (*oauth2.Token, error) {
	result := requests.New(p.RedeemURL.String()).
		WithContext(ctx).
		WithMethod(http.MethodPost).
		WithBody(bytes.NewBufferString(params.Encode())).
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		Do()

	var token oauth2.Token
	if err := result.UnmarshalInto(&token); err != nil {
		return nil, fmt.Errorf("unable to unmarshal token response: %w", err)
	}

	// oauth2.Token keeps the wire value separate from the computed expiry.
	if token.ExpiresIn != 0 {
		token.Expiry = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)
	}

	// Keep id_token and other provider-specific fields available through Extra.
	var raw map[string]interface{}
	if err := result.UnmarshalInto(&raw); err != nil {
		return nil, fmt.Errorf("unable to unmarshal token response: %w", err)
	}

	return token.WithExtra(raw), nil
}
