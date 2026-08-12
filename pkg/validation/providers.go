package validation

import (
	"fmt"
	"os"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/util/ptr"
)

var supportedOIDCSigningAlgorithms = map[jose.SignatureAlgorithm]struct{}{
	jose.EdDSA: {},
	jose.HS256: {},
	jose.HS384: {},
	jose.HS512: {},
	jose.RS256: {},
	jose.RS384: {},
	jose.RS512: {},
	jose.ES256: {},
	jose.ES384: {},
	jose.ES512: {},
	jose.PS256: {},
	jose.PS384: {},
	jose.PS512: {},
}

// validateProviders is the initial validation migration for multiple providrers
// It currently includes only logic that can verify the providers one by one and does not break the valdation pipe
func validateProviders(o *options.Options) []string {
	msgs := []string{}

	// validate general multiple provider configuration
	if len(o.Providers) == 0 {
		msgs = append(msgs, "at least one provider has to be defined")
	}
	if o.SkipProviderButton && len(o.Providers) > 1 {
		msgs = append(msgs, "SkipProviderButton and multiple providers are mutually exclusive")
	}

	providerIDs := make(map[string]struct{})

	for _, provider := range o.Providers {
		msgs = append(msgs, validateProvider(provider, providerIDs)...)
	}

	return msgs
}

func validateProvider(provider options.Provider, providerIDs map[string]struct{}) []string {
	msgs := []string{}

	if provider.ID == "" {
		msgs = append(msgs, "provider has empty id: ids are required for all providers")
	}

	// Ensure provider IDs are unique
	if _, ok := providerIDs[provider.ID]; ok {
		msgs = append(msgs, fmt.Sprintf("multiple providers found with id %s: provider ids must be unique", provider.ID))
	}
	providerIDs[provider.ID] = struct{}{}

	if provider.ClientID == "" {
		msgs = append(msgs, "provider missing setting: client-id")
	}

	if providerRequiresClientSecret(provider) {
		msgs = append(msgs, validateClientSecret(provider)...)
	}

	msgs = append(msgs, validateClientAssertion(provider)...)
	msgs = append(msgs, validatePrivateKeyJWT(provider)...)

	if provider.Type == "google" {
		msgs = append(msgs, validateGoogleConfig(provider)...)
	}

	if provider.Type == "entra-id" {
		msgs = append(msgs, validateEntraConfig(provider)...)
	}

	msgs = append(msgs, validateOIDCSigningAlgorithms(provider)...)

	return msgs
}

func validateOIDCSigningAlgorithms(provider options.Provider) []string {
	msgs := []string{}

	for _, algorithm := range provider.OIDCConfig.EnabledSigningAlgs {
		if _, ok := supportedOIDCSigningAlgorithms[jose.SignatureAlgorithm(algorithm)]; ok {
			continue
		}

		msgs = append(msgs, fmt.Sprintf("provider %s has invalid EnabledSigningAlgs entry %q", provider.ID, algorithm))
	}

	return msgs
}

// providerRequiresClientSecret checks if provider requires client secret to be set
// or it can be omitted in favor of JWT token to authenticate oAuth client
func providerRequiresClientSecret(provider options.Provider) bool {
	if provider.ClientAssertionFile != "" {
		return false
	}

	if provider.PrivateKeyJWT.IsEnabled() {
		return false
	}

	if provider.Type == "entra-id" && ptr.Deref(provider.MicrosoftEntraIDConfig.FederatedTokenAuth, options.DefaultMicrosoftEntraIDUseFederatedToken) {
		return false
	}

	if provider.Type == "login.gov" {
		return false
	}

	return true
}

// clientAssertionSupportedProviders use the OIDC token request implementation
// and are known to work against a provider that accepts externally issued
// assertions.
var clientAssertionSupportedProviders = map[options.ProviderType]struct{}{
	options.OIDCProvider:         {},
	options.KeycloakOIDCProvider: {},
}

// validateClientAssertion checks JWT client assertion settings.
func validateClientAssertion(provider options.Provider) []string {
	if provider.ClientAssertionFile == "" {
		return nil
	}

	msgs := []string{}

	if _, ok := clientAssertionSupportedProviders[provider.Type]; !ok {
		msgs = append(msgs, fmt.Sprintf("provider %s: client-assertion-file is not supported by the %q provider", provider.ID, provider.Type))
	}

	if provider.ClientSecret != "" || provider.ClientSecretFile != "" {
		msgs = append(msgs, fmt.Sprintf("provider %s: client-assertion-file is mutually exclusive with client-secret and client-secret-file", provider.ID))
	}

	if _, err := os.Stat(provider.ClientAssertionFile); err != nil { // #nosec G304
		msgs = append(msgs, "could not read client assertion file: "+provider.ClientAssertionFile)
	}

	return msgs
}

// privateKeyJWTSupportedProviders sign their token requests through the OIDC
// token request implementation, which is where the client assertion is applied.
var privateKeyJWTSupportedProviders = map[options.ProviderType]struct{}{
	options.OIDCProvider:         {},
	options.KeycloakOIDCProvider: {},
	options.ADFSProvider:         {},
	options.GitLabProvider:       {},
	options.CidaasProvider:       {},
}

// validatePrivateKeyJWT checks private_key_jwt client authentication settings.
func validatePrivateKeyJWT(provider options.Provider) []string {
	privateKeyJWT := provider.PrivateKeyJWT
	if !privateKeyJWT.IsEnabled() {
		return nil
	}

	msgs := []string{}

	if _, ok := privateKeyJWTSupportedProviders[provider.Type]; !ok {
		msgs = append(msgs, fmt.Sprintf("provider %s: private-key-jwt is not supported by the %q provider", provider.ID, provider.Type))
	}

	if provider.ClientSecret != "" || provider.ClientSecretFile != "" {
		msgs = append(msgs, fmt.Sprintf("provider %s: private-key-jwt is mutually exclusive with client-secret and client-secret-file", provider.ID))
	}

	if provider.ClientAssertionFile != "" {
		msgs = append(msgs, fmt.Sprintf("provider %s: private-key-jwt is mutually exclusive with client-assertion-file", provider.ID))
	}

	if privateKeyJWT.Key != "" && privateKeyJWT.KeyFile != "" {
		msgs = append(msgs, fmt.Sprintf("provider %s: private-key-jwt-key is mutually exclusive with private-key-jwt-key-file", provider.ID))
	}

	if privateKeyJWT.KeyFile != "" {
		if _, err := os.ReadFile(privateKeyJWT.KeyFile); err != nil { // #nosec G304
			msgs = append(msgs, "could not read private key file: "+privateKeyJWT.KeyFile)
		}
	}

	if algorithm := privateKeyJWT.SigningAlgorithm; algorithm != "" {
		if _, ok := options.PrivateKeyJWTSigningAlgorithms[algorithm]; !ok {
			msgs = append(msgs, fmt.Sprintf("provider %s has invalid private-key-jwt-signing-algorithm %q", provider.ID, algorithm))
		}
	}

	// Providers reject long lived client assertions, so catch an unusable
	// lifetime here rather than on every token request.
	if privateKeyJWT.Expire < 0 {
		msgs = append(msgs, fmt.Sprintf("provider %s: private-key-jwt-expire must be positive", provider.ID))
	}
	if privateKeyJWT.Expire > options.MaxPrivateKeyJWTExpire {
		msgs = append(msgs, fmt.Sprintf("provider %s: private-key-jwt-expire must not exceed %s", provider.ID, options.MaxPrivateKeyJWTExpire))
	}

	return msgs
}

func validateClientSecret(provider options.Provider) []string {
	msgs := []string{}

	if provider.ClientSecret == "" && provider.ClientSecretFile == "" {
		msgs = append(msgs, "missing setting: client-secret or client-secret-file")
	}
	if provider.ClientSecret == "" && provider.ClientSecretFile != "" {
		_, err := os.ReadFile(provider.ClientSecretFile)
		if err != nil {
			msgs = append(msgs, "could not read client secret file: "+provider.ClientSecretFile)
		}
	}

	return msgs
}

func validateGoogleConfig(provider options.Provider) []string {
	msgs := []string{}

	hasAdminEmail := provider.GoogleConfig.AdminEmail != ""
	hasSAJSON := provider.GoogleConfig.ServiceAccountJSON != ""
	useADC := ptr.Deref(provider.GoogleConfig.UseApplicationDefaultCredentials, options.DefaultUseApplicationDefaultCredentials)

	if !hasAdminEmail && !hasSAJSON && !useADC {
		return msgs
	}

	if !hasAdminEmail {
		msgs = append(msgs, "missing setting: google-admin-email")
	}

	_, err := os.Stat(provider.GoogleConfig.ServiceAccountJSON)
	if !useADC {
		if !hasSAJSON {
			msgs = append(msgs, "missing setting: google-service-account-json or google-use-application-default-credentials")
		} else if err != nil {
			msgs = append(msgs, fmt.Sprintf("Google credentials file not found: %s", provider.GoogleConfig.ServiceAccountJSON))
		}
	} else if hasSAJSON {
		msgs = append(msgs, "invalid setting: can't use both google-service-account-json and google-use-application-default-credentials")
	}

	return msgs
}

func validateEntraConfig(provider options.Provider) []string {
	msgs := []string{}

	if ptr.Deref(provider.MicrosoftEntraIDConfig.FederatedTokenAuth, options.DefaultMicrosoftEntraIDUseFederatedToken) {
		federatedTokenPath := os.Getenv("AZURE_FEDERATED_TOKEN_FILE")

		if federatedTokenPath == "" {
			msgs = append(msgs, "entra federated token authentication is enabled, but AZURE_FEDERATED_TOKEN_FILE variable is not set, check your workload identity configuration.")
			return msgs
		}

		// #nosec G703 -- AZURE_FEDERATED_TOKEN_FILE is set by the operator, not user input
		_, err := os.Stat(federatedTokenPath)
		if err != nil {
			msgs = append(msgs, "could not read entra federated token file")
		}
	}

	return msgs
}
