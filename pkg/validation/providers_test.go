package validation

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Providers", func() {
	type validateProvidersTableInput struct {
		options    *options.Options
		errStrings []string
	}

	validProvider := options.Provider{
		ID:           "ProviderID",
		ClientID:     "ClientID",
		ClientSecret: "ClientSecret",
	}

	validOIDCSigningAlgorithmsProvider := options.Provider{
		ID:           "ProviderIDOIDCSigningAlgorithms",
		ClientID:     "ClientID",
		ClientSecret: "ClientSecret",
		OIDCConfig: options.OIDCOptions{
			EnabledSigningAlgs: []string{"RS256", "EdDSA"},
		},
	}

	invalidOIDCSigningAlgorithmsProvider := options.Provider{
		ID:           "ProviderIDInvalidOIDCSigningAlgorithms",
		ClientID:     "ClientID",
		ClientSecret: "ClientSecret",
		OIDCConfig: options.OIDCOptions{
			EnabledSigningAlgs: []string{"RS256", "invalid"},
		},
	}

	invalidOIDCSigningAlgorithmCaseProvider := options.Provider{
		ID:           "ProviderIDInvalidOIDCSigningAlgorithmCase",
		ClientID:     "ClientID",
		ClientSecret: "ClientSecret",
		OIDCConfig: options.OIDCOptions{
			EnabledSigningAlgs: []string{"rs256"},
		},
	}

	validLoginGovProvider := options.Provider{
		Type:         "login.gov",
		ID:           "ProviderIDLoginGov",
		ClientID:     "ClientID",
		ClientSecret: "ClientSecret",
	}

	missingIDProvider := options.Provider{
		ClientID:     "ClientID",
		ClientSecret: "ClientSecret",
	}

	missingProvider := "at least one provider has to be defined"
	emptyIDMsg := "provider has empty id: ids are required for all providers"
	duplicateProviderIDMsg := "multiple providers found with id ProviderID: provider ids must be unique"
	skipButtonAndMultipleProvidersMsg := "SkipProviderButton and multiple providers are mutually exclusive"
	invalidOIDCSigningAlgorithmMsg := "provider ProviderIDInvalidOIDCSigningAlgorithms has invalid EnabledSigningAlgs entry \"invalid\""
	invalidOIDCSigningAlgorithmCaseMsg := "provider ProviderIDInvalidOIDCSigningAlgorithmCase has invalid EnabledSigningAlgs entry \"rs256\""

	DescribeTable("validateProviders",
		func(o *validateProvidersTableInput) {
			Expect(validateProviders(o.options)).To(ConsistOf(o.errStrings))
		},
		Entry("with no providers", &validateProvidersTableInput{
			options:    &options.Options{},
			errStrings: []string{missingProvider},
		}),
		Entry("with valid providers", &validateProvidersTableInput{
			options: &options.Options{
				Providers: options.Providers{
					validProvider,
					validLoginGovProvider,
				},
			},
			errStrings: []string{},
		}),
		Entry("with an empty providerID", &validateProvidersTableInput{
			options: &options.Options{
				Providers: options.Providers{
					missingIDProvider,
				},
			},
			errStrings: []string{emptyIDMsg},
		}),
		Entry("with same providerID", &validateProvidersTableInput{
			options: &options.Options{
				Providers: options.Providers{
					validProvider,
					validProvider,
				},
			},
			errStrings: []string{duplicateProviderIDMsg},
		}),
		Entry("with multiple providers and skip provider button", &validateProvidersTableInput{
			options: &options.Options{
				SkipProviderButton: true,
				Providers: options.Providers{
					validProvider,
					validLoginGovProvider,
				},
			},
			errStrings: []string{skipButtonAndMultipleProvidersMsg},
		}),
		Entry("with valid OIDC signing algorithms", &validateProvidersTableInput{
			options: &options.Options{
				Providers: options.Providers{
					validOIDCSigningAlgorithmsProvider,
				},
			},
			errStrings: []string{},
		}),
		Entry("with an invalid OIDC signing algorithm", &validateProvidersTableInput{
			options: &options.Options{
				Providers: options.Providers{
					invalidOIDCSigningAlgorithmsProvider,
				},
			},
			errStrings: []string{invalidOIDCSigningAlgorithmMsg},
		}),
		Entry("with an OIDC signing algorithm using invalid casing", &validateProvidersTableInput{
			options: &options.Options{
				Providers: options.Providers{
					invalidOIDCSigningAlgorithmCaseProvider,
				},
			},
			errStrings: []string{invalidOIDCSigningAlgorithmCaseMsg},
		}),
	)

	Context("with a client assertion file", func() {
		var assertionFile string

		BeforeEach(func() {
			assertionFile = filepath.Join(GinkgoT().TempDir(), "token")
			Expect(os.WriteFile(assertionFile, []byte("assertion"), 0600)).To(Succeed())
		})

		assertionProvider := func(providerType options.ProviderType, file string) options.Provider {
			return options.Provider{
				ID:                  "ProviderIDAssertion",
				Type:                providerType,
				ClientID:            "ClientID",
				ClientAssertionFile: file,
			}
		}

		validate := func(provider options.Provider) []string {
			return validateProviders(&options.Options{Providers: options.Providers{provider}})
		}

		It("does not require a client secret", func() {
			Expect(validate(assertionProvider(options.OIDCProvider, assertionFile))).To(BeEmpty())
		})

		It("is accepted by the keycloak-oidc provider", func() {
			Expect(validate(assertionProvider(options.KeycloakOIDCProvider, assertionFile))).To(BeEmpty())
		})

		It("rejects a client secret set alongside it", func() {
			provider := assertionProvider(options.OIDCProvider, assertionFile)
			provider.ClientSecret = "ClientSecret"

			Expect(validate(provider)).To(ConsistOf(
				"provider ProviderIDAssertion: client-assertion-file is mutually exclusive with client-secret and client-secret-file",
			))
		})

		It("rejects a client secret file set alongside it", func() {
			provider := assertionProvider(options.OIDCProvider, assertionFile)
			provider.ClientSecretFile = filepath.Join(GinkgoT().TempDir(), "client-secret")
			Expect(os.WriteFile(provider.ClientSecretFile, []byte("secret"), 0600)).To(Succeed())

			Expect(validate(provider)).To(ConsistOf(
				"provider ProviderIDAssertion: client-assertion-file is mutually exclusive with client-secret and client-secret-file",
			))
		})

		It("rejects unsupported providers", func() {
			for _, providerType := range []options.ProviderType{
				options.MicrosoftEntraIDProvider,
				options.GoogleProvider,
				options.GitLabProvider,
				options.ADFSProvider,
				options.CidaasProvider,
			} {
				Expect(validate(assertionProvider(providerType, assertionFile))).To(ConsistOf(
					fmt.Sprintf("provider ProviderIDAssertion: client-assertion-file is not supported by the %q provider", providerType),
				), string(providerType))
			}
		})

		It("rejects an unreadable file", func() {
			Expect(validate(assertionProvider(options.OIDCProvider, "/does/not/exist"))).To(ConsistOf(
				"could not read client assertion file: /does/not/exist",
			))
		})
	})

	Context("with private_key_jwt", func() {
		var keyFile string

		BeforeEach(func() {
			keyFile = filepath.Join(GinkgoT().TempDir(), "key.pem")
			// Validation only checks the file is readable, the key itself is
			// parsed when the provider is built.
			Expect(os.WriteFile(keyFile, []byte("key"), 0600)).To(Succeed())
		})

		privateKeyJWTProvider := func(providerType options.ProviderType, privateKeyJWT options.PrivateKeyJWTOptions) options.Provider {
			return options.Provider{
				ID:            "ProviderIDPrivateKeyJWT",
				Type:          providerType,
				ClientID:      "ClientID",
				PrivateKeyJWT: privateKeyJWT,
			}
		}

		validate := func(provider options.Provider) []string {
			return validateProviders(&options.Options{Providers: options.Providers{provider}})
		}

		It("does not require a client secret", func() {
			Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
				KeyFile: keyFile,
			}))).To(BeEmpty())
		})

		It("accepts an inline key", func() {
			Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
				Key: "inline-key",
			}))).To(BeEmpty())
		})

		It("is accepted by every OIDC based provider", func() {
			for _, providerType := range []options.ProviderType{
				options.OIDCProvider,
				options.KeycloakOIDCProvider,
				options.ADFSProvider,
				options.GitLabProvider,
				options.CidaasProvider,
			} {
				Expect(validate(privateKeyJWTProvider(providerType, options.PrivateKeyJWTOptions{
					KeyFile: keyFile,
				}))).To(BeEmpty(), string(providerType))
			}
		})

		It("rejects unsupported providers", func() {
			for _, providerType := range []options.ProviderType{
				options.MicrosoftEntraIDProvider,
				options.GoogleProvider,
				options.GitHubProvider,
			} {
				Expect(validate(privateKeyJWTProvider(providerType, options.PrivateKeyJWTOptions{
					KeyFile: keyFile,
				}))).To(ConsistOf(
					fmt.Sprintf("provider ProviderIDPrivateKeyJWT: private-key-jwt is not supported by the %q provider", providerType),
				), string(providerType))
			}
		})

		It("rejects a client secret set alongside it", func() {
			provider := privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{KeyFile: keyFile})
			provider.ClientSecret = "ClientSecret"

			Expect(validate(provider)).To(ConsistOf(
				"provider ProviderIDPrivateKeyJWT: private-key-jwt is mutually exclusive with client-secret and client-secret-file",
			))
		})

		It("rejects a client assertion file set alongside it", func() {
			provider := privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{KeyFile: keyFile})
			provider.ClientAssertionFile = keyFile

			Expect(validate(provider)).To(ConsistOf(
				"provider ProviderIDPrivateKeyJWT: private-key-jwt is mutually exclusive with client-assertion-file",
			))
		})

		It("rejects both a key and a key file", func() {
			Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
				Key:     "inline-key",
				KeyFile: keyFile,
			}))).To(ConsistOf(
				"provider ProviderIDPrivateKeyJWT: private-key-jwt-key is mutually exclusive with private-key-jwt-key-file",
			))
		})

		It("rejects an unreadable key file", func() {
			Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
				KeyFile: "/does/not/exist",
			}))).To(ConsistOf(
				"could not read private key file: /does/not/exist",
			))
		})

		It("accepts every supported signing algorithm", func() {
			for _, algorithm := range []string{
				"RS256", "RS384", "RS512",
				"PS256", "PS384", "PS512",
				"ES256", "ES384", "ES512",
			} {
				Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
					KeyFile:          keyFile,
					SigningAlgorithm: algorithm,
				}))).To(BeEmpty(), algorithm)
			}
		})

		It("rejects an unsupported signing algorithm", func() {
			Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
				KeyFile:          keyFile,
				SigningAlgorithm: "HS256",
			}))).To(ConsistOf(
				`provider ProviderIDPrivateKeyJWT has invalid private-key-jwt-signing-algorithm "HS256"`,
			))
		})

		It("rejects an assertion lifetime longer than an hour", func() {
			Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
				KeyFile: keyFile,
				Expire:  2 * time.Hour,
			}))).To(ConsistOf(
				"provider ProviderIDPrivateKeyJWT: private-key-jwt-expire must not exceed 1h0m0s",
			))
		})

		It("rejects a negative assertion lifetime", func() {
			Expect(validate(privateKeyJWTProvider(options.OIDCProvider, options.PrivateKeyJWTOptions{
				KeyFile: keyFile,
				Expire:  -time.Minute,
			}))).To(ConsistOf(
				"provider ProviderIDPrivateKeyJWT: private-key-jwt-expire must be positive",
			))
		})
	})
})
