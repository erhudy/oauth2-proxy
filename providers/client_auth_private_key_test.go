package providers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testRSAKeyPEM(t *testing.T) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}))
}

func testECKeyPEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func writeTestKeyFile(t *testing.T, keyPEM string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(path, []byte(keyPEM), 0600))

	return path
}

// parseTestAssertion parses an assertion back with the signer's own public key,
// which verifies the signature as a side effect.
func parseTestAssertion(t *testing.T, signer *privateKeyJWTSigner, assertion string) *jwt.Token {
	t.Helper()

	token, err := jwt.Parse(assertion, func(_ *jwt.Token) (interface{}, error) {
		switch key := signer.key.(type) {
		case *rsa.PrivateKey:
			return key.Public(), nil
		case *ecdsa.PrivateKey:
			return key.Public(), nil
		default:
			return nil, fmt.Errorf("unexpected key type %T", signer.key)
		}
	}, jwt.WithoutClaimsValidation())
	require.NoError(t, err)

	return token
}

func TestNewPrivateKeyJWTSigner(t *testing.T) {
	rsaPEM := testRSAKeyPEM(t)

	t.Run("defaults to RS256 and a five minute lifetime", func(t *testing.T) {
		signer, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
			Key: rsaPEM,
		})
		require.NoError(t, err)

		assert.Equal(t, "RS256", signer.signingMethod.Alg())
		assert.Equal(t, 5*time.Minute, signer.expire)
		assert.Equal(t, "https://idp.example.com/token", signer.audience)
		assert.Empty(t, signer.keyID)
	})

	t.Run("reads the key from a file", func(t *testing.T) {
		signer, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
			KeyFile: writeTestKeyFile(t, rsaPEM),
		})
		require.NoError(t, err)
		assert.NotNil(t, signer.key)
	})

	t.Run("audience overrides the token endpoint default", func(t *testing.T) {
		signer, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
			Key:      rsaPEM,
			Audience: "https://idp.example.com",
		})
		require.NoError(t, err)
		assert.Equal(t, "https://idp.example.com", signer.audience)
	})

	t.Run("accepts every supported algorithm with a matching key", func(t *testing.T) {
		keys := map[string]string{
			"RS256": rsaPEM,
			"RS384": rsaPEM,
			"RS512": rsaPEM,
			"PS256": rsaPEM,
			"PS384": rsaPEM,
			"PS512": rsaPEM,
			"ES256": testECKeyPEM(t, elliptic.P256()),
			"ES384": testECKeyPEM(t, elliptic.P384()),
			"ES512": testECKeyPEM(t, elliptic.P521()),
		}

		for algorithm, keyPEM := range keys {
			signer, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
				Key:              keyPEM,
				SigningAlgorithm: algorithm,
			})
			require.NoError(t, err, algorithm)
			assert.Equal(t, algorithm, signer.signingMethod.Alg())

			assertion, err := signer.Sign()
			require.NoError(t, err, algorithm)
			assert.NotEmpty(t, assertion, algorithm)
		}
	})

	t.Run("rejects an unknown algorithm", func(t *testing.T) {
		_, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
			Key:              rsaPEM,
			SigningAlgorithm: "HS256",
		})
		assert.EqualError(t, err, `unsupported private key JWT signing algorithm: "HS256"`)
	})

	t.Run("rejects a key that does not match the algorithm", func(t *testing.T) {
		_, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
			Key:              rsaPEM,
			SigningAlgorithm: "ES256",
		})
		assert.ErrorContains(t, err, "could not parse ECDSA private key from PEM")
	})

	t.Run("rejects both key and key file", func(t *testing.T) {
		_, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
			Key:     rsaPEM,
			KeyFile: writeTestKeyFile(t, rsaPEM),
		})
		assert.EqualError(t, err, "cannot set both private-key-jwt-key and private-key-jwt-key-file")
	})

	t.Run("rejects a missing key", func(t *testing.T) {
		_, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{})
		assert.EqualError(t, err, "private_key_jwt requires a private key for signing client assertions")
	})

	t.Run("rejects an unreadable key file", func(t *testing.T) {
		_, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
			KeyFile: "/does/not/exist",
		})
		assert.EqualError(t, err, "could not read private key file: /does/not/exist")
	})
}

func TestPrivateKeyJWTSignerSign(t *testing.T) {
	rsaPEM := testRSAKeyPEM(t)

	newSigner := func(t *testing.T, opts options.PrivateKeyJWTOptions) *privateKeyJWTSigner {
		t.Helper()

		if opts.Key == "" && opts.KeyFile == "" {
			opts.Key = rsaPEM
		}
		signer, err := newPrivateKeyJWTSigner("client-id", "https://idp.example.com/token", opts)
		require.NoError(t, err)

		return signer
	}

	t.Run("sets the claims required by RFC 7523", func(t *testing.T) {
		signer := newSigner(t, options.PrivateKeyJWTOptions{Expire: time.Minute})

		assertion, err := signer.Sign()
		require.NoError(t, err)

		token := parseTestAssertion(t, signer, assertion)
		claims, ok := token.Claims.(jwt.MapClaims)
		require.True(t, ok)

		assert.Equal(t, "client-id", claims["iss"])
		assert.Equal(t, "client-id", claims["sub"])
		assert.Equal(t, []interface{}{"https://idp.example.com/token"}, claims["aud"])
		assert.NotEmpty(t, claims["jti"])

		issuedAt, err := token.Claims.GetIssuedAt()
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now(), issuedAt.Time, 5*time.Second)

		expiresAt, err := token.Claims.GetExpirationTime()
		require.NoError(t, err)
		assert.WithinDuration(t, time.Now().Add(time.Minute), expiresAt.Time, 5*time.Second)
	})

	t.Run("generates a fresh jti for every assertion", func(t *testing.T) {
		signer := newSigner(t, options.PrivateKeyJWTOptions{})

		first, err := signer.Sign()
		require.NoError(t, err)
		second, err := signer.Sign()
		require.NoError(t, err)

		firstClaims := parseTestAssertion(t, signer, first).Claims.(jwt.MapClaims)
		secondClaims := parseTestAssertion(t, signer, second).Claims.(jwt.MapClaims)

		assert.NotEmpty(t, firstClaims["jti"])
		// Providers such as Okta reject an assertion whose jti they have seen
		assert.NotEqual(t, firstClaims["jti"], secondClaims["jti"])
	})

	t.Run("sets the kid header only when configured", func(t *testing.T) {
		withKeyID := newSigner(t, options.PrivateKeyJWTOptions{KeyID: "key-1"})
		assertion, err := withKeyID.Sign()
		require.NoError(t, err)
		assert.Equal(t, "key-1", parseTestAssertion(t, withKeyID, assertion).Header["kid"])

		withoutKeyID := newSigner(t, options.PrivateKeyJWTOptions{})
		assertion, err = withoutKeyID.Sign()
		require.NoError(t, err)
		assert.NotContains(t, parseTestAssertion(t, withoutKeyID, assertion).Header, "kid")
	})
}

func TestUsesClientAssertionWithPrivateKeyJWT(t *testing.T) {
	signer, err := newPrivateKeyJWTSigner("client", "https://idp.example.com/token", options.PrivateKeyJWTOptions{
		Key: testRSAKeyPEM(t),
	})
	require.NoError(t, err)

	assert.True(t, (&ProviderData{PrivateKeyJWTSigner: signer}).UsesClientAssertion())
}

// newPrivateKeyJWTOIDCSetup mirrors newAssertionOIDCSetup but authenticates with
// a locally signed assertion rather than one read from file.
func newPrivateKeyJWTOIDCSetup(t *testing.T, body []byte) (*httptest.Server, *OIDCProvider, *capturedTokenRequest) {
	t.Helper()

	captured := &capturedTokenRequest{}
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		captured.form = r.PostForm
		captured.authorization = r.Header.Get("Authorization")

		rw.Header().Add("content-type", "application/json")
		_, _ = rw.Write(body)
	}))

	u, err := url.Parse(s.URL)
	require.NoError(t, err)

	provider := newOIDCProvider(u, false)
	provider.ClientSecret = ""

	signer, err := newPrivateKeyJWTSigner(provider.ClientID, provider.RedeemURL.String(), options.PrivateKeyJWTOptions{
		Key: testRSAKeyPEM(t),
	})
	require.NoError(t, err)
	provider.PrivateKeyJWTSigner = signer

	return s, provider, captured
}

// assertSignedAssertion checks the captured request carried a locally signed
// assertion for the expected client and no client secret.
func assertSignedAssertion(t *testing.T, provider *OIDCProvider, captured *capturedTokenRequest) {
	t.Helper()

	assertion := captured.form.Get("client_assertion")
	require.NotEmpty(t, assertion)
	assert.Equal(t, clientAssertionTypeJWTBearer, captured.form.Get("client_assertion_type"))
	assert.Equal(t, oidcClientID, captured.form.Get("client_id"))
	assert.Empty(t, captured.form.Get("client_secret"))
	assert.Empty(t, captured.authorization)

	claims := parseTestAssertion(t, provider.PrivateKeyJWTSigner, assertion).Claims.(jwt.MapClaims)
	assert.Equal(t, oidcClientID, claims["iss"])
	assert.Equal(t, oidcClientID, claims["sub"])
	assert.Equal(t, []interface{}{provider.RedeemURL.String()}, claims["aud"])
	assert.NotEmpty(t, claims["jti"])
}

func TestOIDCProviderRedeemWithPrivateKeyJWT(t *testing.T) {
	idToken, err := newSignedTestIDToken(defaultIDToken)
	require.NoError(t, err)

	body, err := json.Marshal(redeemTokenResponse{
		AccessToken:  accessToken,
		ExpiresIn:    10,
		TokenType:    "Bearer",
		RefreshToken: refreshToken,
		IDToken:      idToken,
	})
	require.NoError(t, err)

	server, provider, captured := newPrivateKeyJWTOIDCSetup(t, body)
	defer server.Close()

	session, err := provider.Redeem(context.Background(), "https://example.com/callback", "code1234", "verifier")
	assert.NoError(t, err)
	assert.Equal(t, accessToken, session.AccessToken)
	assert.Equal(t, idToken, session.IDToken)

	assert.Equal(t, "authorization_code", captured.form.Get("grant_type"))
	assert.Equal(t, "code1234", captured.form.Get("code"))
	assert.Equal(t, "verifier", captured.form.Get("code_verifier"))
	assertSignedAssertion(t, provider, captured)
}

func TestOIDCProviderRefreshSessionWithPrivateKeyJWT(t *testing.T) {
	idToken, err := newSignedTestIDToken(defaultIDToken)
	require.NoError(t, err)

	body, err := json.Marshal(redeemTokenResponse{
		AccessToken:  accessToken,
		ExpiresIn:    3600,
		TokenType:    "Bearer",
		RefreshToken: refreshToken,
		IDToken:      idToken,
	})
	require.NoError(t, err)

	server, provider, captured := newPrivateKeyJWTOIDCSetup(t, body)
	defer server.Close()

	session := &sessions.SessionState{
		AccessToken:  "changeit",
		IDToken:      "changeit",
		RefreshToken: "oldrefresh",
		Email:        "changeit",
		User:         "changeit",
	}

	refreshed, err := provider.RefreshSession(context.Background(), session)
	assert.NoError(t, err)
	assert.True(t, refreshed)
	assert.Equal(t, accessToken, session.AccessToken)
	assert.Equal(t, refreshToken, session.RefreshToken)

	assert.Equal(t, "refresh_token", captured.form.Get("grant_type"))
	assert.Equal(t, "oldrefresh", captured.form.Get("refresh_token"))
	assertSignedAssertion(t, provider, captured)
}
