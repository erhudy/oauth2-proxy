package options

import (
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/util/ptr"
)

const (
	// OIDCEmailClaim is the generic email claim used by the OIDC provider.
	OIDCEmailClaim string = "email"

	// OIDCGroupsClaim is the generic groups claim used by the OIDC provider.
	OIDCGroupsClaim string = "groups"

	// DefaultSkipDiscovery is the default value
	// for OIDCOptions.SkipDiscovery
	DefaultSkipDiscovery bool = false

	// DefaultInsecureSkipNonce is the default value
	// for OIDCOptions.InsecureSkipNonce
	DefaultInsecureSkipNonce bool = true

	// DefaultInsecureAllowUnverifiedEmail is the default value
	// for OIDCOptions.InsecureAllowUnverifiedEmail
	DefaultInsecureAllowUnverifiedEmail bool = false

	// DefaultInsecureSkipIssuerVerification is the default value
	// for OIDCOptions.InsecureSkipIssuerVerification
	DefaultInsecureSkipIssuerVerification bool = false

	// DefaultSkipClaimsFromProfileURL is the default value
	// for Provider.SkipClaimsFromProfileURL
	DefaultSkipClaimsFromProfileURL bool = false

	// DefaultADFSSkipScope is the default value
	// for ADFSOptions.SkipScope
	DefaultADFSSkipScope bool = false

	// DefaultMicrosoftEntraIDUseFederatedToken is the default value
	// for MicrosoftEntraIDOptions.FederatedTokenAuth
	DefaultMicrosoftEntraIDUseFederatedToken bool = false

	// DefaultGoogleUseOrganizationID is the default value
	// for GoogleOptions.UseOrganizationID
	DefaultGoogleUseOrganizationID bool = false

	// DefaultGoogleUseApplicationDefaultCredentials is the default values
	// for GoogleOptions.UseApplicationDefaultCredentials
	DefaultUseApplicationDefaultCredentials bool = false

	// DefaultUseSystemTrustStore is the default value
	// for Provider.UseSystemTrustStore
	DefaultUseSystemTrustStore bool = false

	// DefaultPrivateKeyJWTSigningAlgorithm is the default value
	// for PrivateKeyJWTOptions.SigningAlgorithm
	DefaultPrivateKeyJWTSigningAlgorithm string = "RS256"

	// DefaultPrivateKeyJWTExpire is the default value
	// for PrivateKeyJWTOptions.Expire
	DefaultPrivateKeyJWTExpire time.Duration = 5 * time.Minute

	// MaxPrivateKeyJWTExpire is the longest assertion lifetime accepted.
	// Providers reject long lived client assertions, Okta for instance fails
	// any assertion expiring more than an hour in the future.
	MaxPrivateKeyJWTExpire time.Duration = time.Hour
)

// OIDCAudienceClaims is the generic audience claim list used by the OIDC provider.
var OIDCAudienceClaims = []string{"aud"}

// Private key types accepted for signing private_key_jwt client assertions.
const (
	PrivateKeyTypeRSA   string = "RSA"
	PrivateKeyTypeECDSA string = "ECDSA"
)

// PrivateKeyJWTSigningAlgorithms maps each JWS algorithm supported for signing
// private_key_jwt client assertions to the private key type it requires.
var PrivateKeyJWTSigningAlgorithms = map[string]string{
	DefaultPrivateKeyJWTSigningAlgorithm: PrivateKeyTypeRSA,

	"RS384": PrivateKeyTypeRSA,
	"RS512": PrivateKeyTypeRSA,
	"PS256": PrivateKeyTypeRSA,
	"PS384": PrivateKeyTypeRSA,
	"PS512": PrivateKeyTypeRSA,
	"ES256": PrivateKeyTypeECDSA,
	"ES384": PrivateKeyTypeECDSA,
	"ES512": PrivateKeyTypeECDSA,
}

// The provider can be selected using the `provider` configuration value, or
// set in the [`providers` array using
// AlphaConfig](https://oauth2-proxy.github.io/oauth2-proxy/configuration/alpha-config#providers).
// However, [**the feature to implement multiple providers is not
// complete**](https://github.com/oauth2-proxy/oauth2-proxy/issues/926).
type Providers []Provider

// Provider holds all configuration for a single provider
type Provider struct {
	// ClientID is the OAuth Client ID that is defined in the provider
	// This value is required for all providers.
	ClientID string `yaml:"clientID,omitempty"`
	// ClientSecret is the OAuth Client Secret that is defined in the provider
	// This value is required for all providers.
	ClientSecret string `yaml:"clientSecret,omitempty"`
	// ClientSecretFile is the name of the file
	// containing the OAuth Client Secret, it will be used if ClientSecret is not set.
	ClientSecretFile string `yaml:"clientSecretFile,omitempty"`
	// ClientAssertionFile is the path to a JWT client assertion (RFC 7523) used
	// at the token endpoint instead of a client secret. It is re-read on every
	// token request, so it can hold a credential rotated in place. It is
	// mutually exclusive with ClientSecret and ClientSecretFile.
	ClientAssertionFile string `yaml:"clientAssertionFile,omitempty"`
	// PrivateKeyJWT configures the private_key_jwt client authentication method,
	// where OAuth2 Proxy signs the JWT client assertion (RFC 7523) itself with a
	// private key whose public half is registered with the provider. It is
	// mutually exclusive with ClientSecret, ClientSecretFile and
	// ClientAssertionFile.
	PrivateKeyJWT PrivateKeyJWTOptions `yaml:"privateKeyJWT,omitempty"`

	// KeycloakConfig holds all configurations for Keycloak provider.
	KeycloakConfig KeycloakOptions `yaml:"keycloakConfig,omitempty"`
	// AzureConfig holds all configurations for Azure provider.
	AzureConfig AzureOptions `yaml:"azureConfig,omitempty"`
	// MicrosoftEntraIDConfig holds all configurations for Entra ID provider.
	MicrosoftEntraIDConfig MicrosoftEntraIDOptions `yaml:"microsoftEntraIDConfig,omitempty"`
	// ADFSConfig holds all configurations for ADFS provider.
	ADFSConfig ADFSOptions `yaml:"ADFSConfig,omitempty"`
	// BitbucketConfig holds all configurations for Bitbucket provider.
	BitbucketConfig BitbucketOptions `yaml:"bitbucketConfig,omitempty"`
	// GitHubConfig holds all configurations for GitHubC provider.
	GitHubConfig GitHubOptions `yaml:"githubConfig,omitempty"`
	// GitLabConfig holds all configurations for GitLab provider.
	GitLabConfig GitLabOptions `yaml:"gitlabConfig,omitempty"`
	// GoogleConfig holds all configurations for Google provider.
	GoogleConfig GoogleOptions `yaml:"googleConfig,omitempty"`
	// OIDCConfig holds all configurations for OIDC provider
	// or providers utilize OIDC configurations.
	OIDCConfig OIDCOptions `yaml:"oidcConfig,omitempty"`
	// LoginGovConfig holds all configurations for LoginGov provider.
	LoginGovConfig LoginGovOptions `yaml:"loginGovConfig,omitempty"`

	// ID should be a unique identifier for the provider.
	// This value is required for all providers.
	ID string `yaml:"id,omitempty"`
	// Type is the OAuth provider
	// must be set from the supported providers group,
	// otherwise 'Google' is set as default
	Type ProviderType `yaml:"provider,omitempty"`
	// Name is the providers display name
	// if set, it will be shown to the users in the login page.
	Name string `yaml:"name,omitempty"`
	// CAFiles is a list of paths to CA certificates that should be used when connecting to the provider.
	// If not specified, the default Go trust sources are used instead
	CAFiles []string `yaml:"caFiles,omitempty"`
	// UseSystemTrustStore determines if your custom CA files and the system trust store are used
	// If set to true, your custom CA files and the system trust store are used otherwise only your custom CA files.
	UseSystemTrustStore *bool `yaml:"useSystemTrustStore,omitempty"`
	// LoginURL is the authentication endpoint
	LoginURL string `yaml:"loginURL,omitempty"`
	// LoginURLParameters defines the parameters that can be passed from the start URL to the IdP login URL
	LoginURLParameters []LoginURLParameter `yaml:"loginURLParameters,omitempty"`
	// AuthRequestResponseMode defines the response mode to request during authorization request
	AuthRequestResponseMode string `yaml:"authRequestResponseMode,omitempty"`
	// RedeemURL is the token redemption endpoint
	RedeemURL string `yaml:"redeemURL,omitempty"`
	// ProfileURL is the profile access endpoint
	ProfileURL string `yaml:"profileURL,omitempty"`
	// SkipClaimsFromProfileURL allows to skip request to Profile URL for resolving claims not present in id_token
	// default set to 'false'
	SkipClaimsFromProfileURL *bool `yaml:"skipClaimsFromProfileURL,omitempty"`
	// ProtectedResource is the resource that is protected (Azure AD and ADFS only)
	ProtectedResource string `yaml:"resource,omitempty"`
	// ValidateURL is the access token validation endpoint
	ValidateURL string `yaml:"validateURL,omitempty"`
	// Scope is the OAuth scope specification
	Scope string `yaml:"scope,omitempty"`
	// AllowedGroups is a list of restrict logins to members of this group
	AllowedGroups []string `yaml:"allowedGroups,omitempty"`
	// The code challenge method
	CodeChallengeMethod string `yaml:"code_challenge_method,omitempty"`

	// Additional claims to be obtained from the upstream IDP, either from the id_token or from the userinfo endpoint if configured.
	AdditionalClaims []string `yaml:"additionalClaims,omitempty"`

	// URL to call to perform backend logout, `{id_token}` would be replaced by the actual `id_token` if available in the session
	BackendLogoutURL string `yaml:"backendLogoutURL"`
}

// ProviderType is used to enumerate the different provider type options
// Valid options are: adfs, azure, bitbucket, digitalocean facebook, github,
// gitlab, google, keycloak, keycloak-oidc, linkedin, login.gov, nextcloud
// and oidc.
type ProviderType string

const (
	// ADFSProvider is the provider type for ADFS
	ADFSProvider ProviderType = "adfs"

	// AzureProvider is the provider type for Azure
	AzureProvider ProviderType = "azure"

	// MicrosoftEntraIDProvider is the provider type for Entra OIDC
	MicrosoftEntraIDProvider ProviderType = "entra-id"

	// BitbucketProvider is the provider type for Bitbucket
	BitbucketProvider ProviderType = "bitbucket"

	// CidaasProvider is the provider type for Cidaas IDP
	CidaasProvider ProviderType = "cidaas"

	// DigitalOceanProvider is the provider type for DigitalOcean
	DigitalOceanProvider ProviderType = "digitalocean"

	// FacebookProvider is the provider type for Facebook
	FacebookProvider ProviderType = "facebook"

	// GitHubProvider is the provider type for GitHub
	GitHubProvider ProviderType = "github"

	// GitLabProvider is the provider type for GitLab
	GitLabProvider ProviderType = "gitlab"

	// GoogleProvider is the provider type for GoogleProvider
	GoogleProvider ProviderType = "google"

	// KeycloakProvider is the provider type for Keycloak
	KeycloakProvider ProviderType = "keycloak"

	// KeycloakOIDCProvider is the provider type for Keycloak OIDC
	KeycloakOIDCProvider ProviderType = "keycloak-oidc"

	// LinkedInProvider is the provider type for LinkedIn
	LinkedInProvider ProviderType = "linkedin"

	// LoginGovProvider is the provider type for LoginGov
	LoginGovProvider ProviderType = "login.gov"

	// NextCloudProvider is the provider type for NextCloud
	NextCloudProvider ProviderType = "nextcloud"

	// OIDCProvider is the provider type for OIDC
	OIDCProvider ProviderType = "oidc"

	// SourceHutProvider is the provider type for SourceHut
	SourceHutProvider ProviderType = "sourcehut"
)

type KeycloakOptions struct {
	// Group enables to restrict login to members of indicated group
	Groups []string `yaml:"groups,omitempty"`

	// Role enables to restrict login to users with role (only available when using the keycloak-oidc provider)
	Roles []string `yaml:"roles,omitempty"`
}

type AzureOptions struct {
	// Tenant directs to a tenant-specific or common (tenant-independent) endpoint
	// Default value is 'common'
	Tenant string `yaml:"tenant,omitempty"`
	// GraphGroupField configures the group field to be used when building the groups list from Microsoft Graph
	// Default value is 'id'
	GraphGroupField string `yaml:"graphGroupField,omitempty"`
}

type MicrosoftEntraIDOptions struct {
	// AllowedTenants is a list of allowed tenants. In case of multi-tenant apps, incoming tokens are
	// issued by different issuers and OIDC issuer verification needs to be disabled.
	// When not specified, all tenants are allowed. Redundant for single-tenant apps
	// (regular ID token validation matches the issuer).
	AllowedTenants []string `yaml:"allowedTenants,omitempty"`

	// FederatedTokenAuth enable oAuth2 client authentication with federated token projected
	// by Entra Workload Identity plugin, instead of client secret.
	FederatedTokenAuth *bool `yaml:"federatedTokenAuth,omitempty"`
}

type ADFSOptions struct {
	// Skip adding the scope parameter in login request
	// Default value is 'false'
	SkipScope *bool `yaml:"skipScope,omitempty"`
}

type BitbucketOptions struct {
	// Team sets restrict logins to members of this team
	Team string `yaml:"team,omitempty"`
	// Repository sets restrict logins to user with access to this repository
	Repository string `yaml:"repository,omitempty"`
}

type GitHubOptions struct {
	// Org sets restrict logins to members of this organisation
	Org string `yaml:"org,omitempty"`
	// Team sets restrict logins to members of this team
	Team string `yaml:"team,omitempty"`
	// Repo sets restrict logins to collaborators of this repository
	Repo string `yaml:"repo,omitempty"`
	// Token is the token to use when verifying repository collaborators
	// it must have push access to the repository
	Token string `yaml:"token,omitempty"`
	// Users allows users with these usernames to login
	// even if they do not belong to the specified org and team or collaborators
	Users []string `yaml:"users,omitempty"`
}

type GitLabOptions struct {
	// Group sets restrict logins to members of this group
	Group []string `yaml:"group,omitempty"`
	// Projects restricts logins to members of these projects
	Projects []string `yaml:"projects,omitempty"`
}

type GoogleOptions struct {
	// Groups sets restrict logins to members of this Google group
	Groups []string `yaml:"group,omitempty"`
	// AdminEmail is the Google admin to impersonate for api calls
	AdminEmail string `yaml:"adminEmail,omitempty"`
	// ServiceAccountJSON is the path to the service account json credentials
	ServiceAccountJSON string `yaml:"serviceAccountJson,omitempty"`
	// UseApplicationDefaultCredentials is a boolean whether to use Application Default Credentials instead of a ServiceAccountJSON
	UseApplicationDefaultCredentials *bool `yaml:"useApplicationDefaultCredentials,omitempty"`
	// TargetPrincipal is the Google Service Account used for Application Default Credentials
	TargetPrincipal string `yaml:"targetPrincipal,omitempty"`
	// UseOrganizationId indicates whether to use the organization ID as the UserName claim
	UseOrganizationID *bool `yaml:"useOrganizationID,omitempty"`
	// admin scope needed for fetching user organization information from admin api, can be one of cloud, user or defaults to readonly
	AdminAPIUserScope string `yaml:"adminAPIUserScope,omitempty"`
}

type OIDCOptions struct {
	// IssuerURL is the OpenID Connect issuer URL
	// eg: https://accounts.google.com
	IssuerURL string `yaml:"issuerURL,omitempty"`
	// InsecureAllowUnverifiedEmail prevents failures if an email address in an id_token is not verified
	// default set to 'false'
	InsecureAllowUnverifiedEmail *bool `yaml:"insecureAllowUnverifiedEmail,omitempty"`
	// InsecureSkipIssuerVerification skips verification of ID token issuers. When false, ID Token Issuers must match the OIDC discovery URL
	// default set to 'false'
	InsecureSkipIssuerVerification *bool `yaml:"insecureSkipIssuerVerification,omitempty"`
	// InsecureSkipNonce skips verifying the ID Token's nonce claim that must match
	// the random nonce sent in the initial OAuth flow. Otherwise, the nonce is checked
	// after the initial OAuth redeem & subsequent token refreshes.
	// default set to 'true'
	// Warning: In a future release, this will change to 'false' by default for enhanced security.
	InsecureSkipNonce *bool `yaml:"insecureSkipNonce,omitempty"`
	// SkipDiscovery allows to skip OIDC discovery and use manually supplied Endpoints
	// default set to 'false'
	SkipDiscovery *bool `yaml:"skipDiscovery,omitempty"`
	// JwksURL is the OpenID Connect JWKS URL
	// eg: https://www.googleapis.com/oauth2/v3/certs
	JwksURL string `yaml:"jwksURL,omitempty"`
	// PublicKeyFiles is a list of paths pointing to public key files in PEM format to use
	// for verifying JWT tokens
	PublicKeyFiles []string `yaml:"publicKeyFiles,omitempty"`
	// EmailClaim indicates which claim contains the user email,
	// default set to 'email'
	EmailClaim string `yaml:"emailClaim,omitempty"`
	// GroupsClaim indicates which claim contains the user groups
	// default set to 'groups'
	GroupsClaim string `yaml:"groupsClaim,omitempty"`
	// UserIDClaim indicates which claim contains the user ID
	// default set to 'email'
	UserIDClaim string `yaml:"userIDClaim,omitempty"`
	// AudienceClaim allows to define any claim that is verified against the client id
	// By default `aud` claim is used for verification.
	AudienceClaims []string `yaml:"audienceClaims,omitempty"`
	// ExtraAudiences is a list of additional audiences that are allowed
	// to pass verification in addition to the client id.
	ExtraAudiences []string `yaml:"extraAudiences,omitempty"`
	// EnabledSigningAlgs is a list of allowed JWT signing algorithms.
	// When discovery is enabled, the effective set is the intersection
	// between this list and the provider's discovered supported algorithms.
	// By default `RS256` is used if nothing has been discovered or specified.
	EnabledSigningAlgs []string `yaml:"enabledSigningAlgs,omitempty"`
}

type LoginGovOptions struct {
	// JWTKey is a private key in PEM format used to sign JWT,
	JWTKey string `yaml:"jwtKey,omitempty"`
	// JWTKeyFile is a path to the private key file in PEM format used to sign the JWT
	JWTKeyFile string `yaml:"jwtKeyFile,omitempty"`
	// PubJWKURL is the JWK pubkey access endpoint
	PubJWKURL string `yaml:"pubjwkURL,omitempty"`
}

// PrivateKeyJWTOptions holds the configuration for the private_key_jwt client
// authentication method, where OAuth2 Proxy signs a JWT client assertion
// (RFC 7523) with its own private key instead of presenting a client secret.
//
// A fresh assertion is signed for every token request, so each one carries a
// unique jti and is only ever used once.
type PrivateKeyJWTOptions struct {
	// Key is a private key in PEM format used to sign the client assertion.
	// Mutually exclusive with KeyFile.
	Key string `yaml:"key,omitempty"`
	// KeyFile is a path to a private key file in PEM format used to sign the
	// client assertion. Mutually exclusive with Key.
	KeyFile string `yaml:"keyFile,omitempty"`
	// SigningAlgorithm is the JWS algorithm used to sign the client assertion.
	// Supported values are RS256, RS384, RS512, PS256, PS384, PS512, ES256,
	// ES384 and ES512. It must match the type of the configured key.
	// Defaults to 'RS256'.
	SigningAlgorithm string `yaml:"signingAlgorithm,omitempty"`
	// KeyID is set as the 'kid' header of the client assertion, allowing the
	// provider to select the right key when more than one is registered.
	// If unset, no 'kid' header is added.
	KeyID string `yaml:"keyID,omitempty"`
	// Expire is the lifetime of the signed client assertion.
	// Defaults to '5m' and may not exceed '1h'.
	Expire time.Duration `yaml:"expire,omitempty"`
	// Audience overrides the 'aud' claim of the client assertion, which
	// defaults to the token endpoint URL. Providers that expect their issuer
	// URL instead can set it here.
	Audience string `yaml:"audience,omitempty"`
}

// IsEnabled reports whether private_key_jwt client authentication is configured.
func (p PrivateKeyJWTOptions) IsEnabled() bool {
	return p.Key != "" || p.KeyFile != ""
}

// EnsureDefaults sets any default values for PrivateKeyJWTOptions fields.
func (p *PrivateKeyJWTOptions) EnsureDefaults() {
	if !p.IsEnabled() {
		return
	}

	if p.SigningAlgorithm == "" {
		p.SigningAlgorithm = DefaultPrivateKeyJWTSigningAlgorithm
	}
	if p.Expire == 0 {
		p.Expire = DefaultPrivateKeyJWTExpire
	}
}

// Legacy default providers configuration
func providerDefaults() Providers {
	providers := Providers{
		{
			Type: "google",
			AzureConfig: AzureOptions{
				Tenant: "common",
			},
			OIDCConfig: OIDCOptions{
				InsecureAllowUnverifiedEmail: ptr.To(DefaultInsecureAllowUnverifiedEmail),
				InsecureSkipNonce:            ptr.To(DefaultInsecureSkipNonce),
				SkipDiscovery:                ptr.To(DefaultSkipDiscovery),
				UserIDClaim:                  OIDCEmailClaim, // Deprecated: Use OIDCEmailClaim
				EmailClaim:                   OIDCEmailClaim,
				GroupsClaim:                  OIDCGroupsClaim,
				AudienceClaims:               OIDCAudienceClaims,
				ExtraAudiences:               []string{},
			},
		},
	}
	return providers
}

// EnsureDefaults sets any default values for Providers fields.
func (p Providers) EnsureDefaults() {
	for i := range p {
		p[i].EnsureDefaults()
	}
}

// EnsureDefaults sets any default values for Provider fields.
func (p *Provider) EnsureDefaults() {
	if p.SkipClaimsFromProfileURL == nil {
		p.SkipClaimsFromProfileURL = ptr.To(DefaultSkipClaimsFromProfileURL)
	}
	if p.UseSystemTrustStore == nil {
		p.UseSystemTrustStore = ptr.To(DefaultUseSystemTrustStore)
	}

	p.OIDCConfig.EnsureDefaults()
	p.MicrosoftEntraIDConfig.EnsureDefaults()
	p.ADFSConfig.EnsureDefaults()
	p.GoogleConfig.EnsureDefaults()
	p.PrivateKeyJWT.EnsureDefaults()
}

// EnsureDefaults sets any default values for OIDCOptions fields.
func (o *OIDCOptions) EnsureDefaults() {
	// Ensure OIDC defaults
	if o.InsecureAllowUnverifiedEmail == nil {
		o.InsecureAllowUnverifiedEmail = ptr.To(DefaultInsecureAllowUnverifiedEmail)
	}
	if o.InsecureSkipNonce == nil {
		o.InsecureSkipNonce = ptr.To(DefaultInsecureSkipNonce)
	}
	if o.SkipDiscovery == nil {
		o.SkipDiscovery = ptr.To(DefaultSkipDiscovery)
	}
	if o.UserIDClaim == "" {
		o.UserIDClaim = OIDCEmailClaim
	}
	if o.EmailClaim == "" {
		o.EmailClaim = OIDCEmailClaim
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = OIDCGroupsClaim
	}
	if len(o.AudienceClaims) == 0 {
		o.AudienceClaims = OIDCAudienceClaims
	}
}

// EnsureDefaults sets any default values for MicrosoftEntraIDOptions fields.
func (me *MicrosoftEntraIDOptions) EnsureDefaults() {
	if me.FederatedTokenAuth == nil {
		me.FederatedTokenAuth = ptr.To(DefaultMicrosoftEntraIDUseFederatedToken)
	}
}

// EnsureDefaults sets any default values for ADFSOptions fields.
func (a *ADFSOptions) EnsureDefaults() {
	if a.SkipScope == nil {
		a.SkipScope = ptr.To(DefaultADFSSkipScope)
	}
}

// EnsureDefaults sets any default values for GoogleOptions fields.
func (g *GoogleOptions) EnsureDefaults() {
	if g.UseOrganizationID == nil {
		g.UseOrganizationID = ptr.To(DefaultGoogleUseOrganizationID)
	}

	if g.UseApplicationDefaultCredentials == nil {
		g.UseApplicationDefaultCredentials = ptr.To(DefaultUseApplicationDefaultCredentials)
	}
}
