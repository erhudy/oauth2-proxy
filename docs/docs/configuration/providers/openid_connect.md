---
id: openid_connect
title: OpenID Connect
---

OpenID Connect is a spec for OAUTH 2.0 + identity that is implemented by many major providers and several open source projects.

This provider was originally built against CoreOS Dex, and we will use it as an example.
The OpenID Connect Provider (OIDC) can also be used to connect to other Identity Providers such as Okta, an example can be found below.

#### Dex

To configure the OIDC provider for Dex, perform the following steps:

1. Download Dex:

    ```
    go get github.com/dexidp/dex
    ```

   See the [getting started guide](https://dexidp.io/docs/getting-started/) for more details.

2. Setup oauth2-proxy with the correct provider and using the default ports and callbacks. Add a configuration block to 
   the `staticClients` section of `examples/config-dev.yaml`:

    ```
    - id: oauth2-proxy
    redirectURIs:
    - 'http://127.0.0.1:4180/oauth2/callback'
    name: 'oauth2-proxy'
    secret: proxy
    ```

3. Launch Dex: from `$GOPATH/github.com/dexidp/dex`, run:

    ```
    bin/dex serve examples/config-dev.yaml
    ```

4. In a second terminal, run the oauth2-proxy with the following args:

    ```shell
    --provider oidc
    --provider-display-name "My OIDC Provider"
    --client-id oauth2-proxy
    --client-secret proxy
    --redirect-url http://127.0.0.1:4180/oauth2/callback
    --oidc-issuer-url http://127.0.0.1:5556/dex
    --cookie-secure=false
    --cookie-secret=secret
    --email-domain kilgore.trout
    ```

   To serve the current working directory as a website under the `/static` endpoint, add:

    ```shell
    --upstream file://$PWD/#/static/
    ```

5. Test the setup by visiting http://127.0.0.1:4180 or http://127.0.0.1:4180/static .

See also [our local testing environment](https://github.com/oauth2-proxy/oauth2-proxy/blob/master/contrib/local-environment) for a self-contained example using Docker and etcd as storage for Dex.

#### Okta

To configure the OIDC provider for Okta, perform the following steps:

1. Log in to Okta using an administrative account. It is suggested you try this in preview first, `example.oktapreview.com`
2. (OPTIONAL) If you want to configure authorization scopes and claims to be passed on to multiple applications,
   you may wish to configure an authorization server for each application. Otherwise, the provided `default` will work.
   * Navigate to **Security** then select **API**
   * Click **Add Authorization Server**, if this option is not available you may require an additional license for a custom 
     authorization server.
   * Fill out the **Name** with something to describe the application you are protecting. e.g. 'Example App'.
   * For **Audience**, pick the URL of the application you wish to protect: https://example.corp.com
   * Fill out a **Description**
   * Add any **Access Policies** you wish to configure to limit application access.
   * The default settings will work for other options.
     [See Okta documentation for more information on Authorization Servers](https://developer.okta.com/docs/guides/customize-authz-server/overview/)
3. Navigate to **Applications** then select **Add Application**.
   * Select **Web** for the **Platform** setting.
   * Select **OpenID Connect** and click **Create**
   * Pick an **Application Name** such as `Example App`.
   * Set the **Login redirect URI** to `https://example.corp.com`.
   * Under **General** set the **Allowed grant types** to `Authorization Code` and `Refresh Token`.
   * Leave the rest as default, taking note of the `Client ID` and `Client Secret`.
   * Under **Assignments** select the users or groups you wish to access your application.
4. Create a configuration file like the following:

    ```
    provider = "oidc"
    redirect_url = "https://example.corp.com/oauth2/callback"
    oidc_issuer_url = "https://corp.okta.com/oauth2/abCd1234"
    upstreams = [
        "https://example.corp.com"
    ]
    email_domains = [
        "corp.com"
    ]
    client_id = "XXXXX"
    client_secret = "YYYYY"
    pass_access_token = true
    cookie_secret = "ZZZZZ"
    skip_provider_button = true
    ```

The `oidc_issuer_url` is based on URL from your **Authorization Server**'s **Issuer** field in step 2, or simply 
https://corp.okta.com. The `client_id` and `client_secret` are configured in the application settings.
Generate a unique `cookie_secret` to encrypt the cookie.

Then you can start the oauth2-proxy with `./oauth2-proxy --config /etc/example.cfg`

#### Okta - localhost

1. Signup for developer account: https://developer.okta.com/signup/
2. Create New `Web` Application: https://$\{your-okta-domain\}/dev/console/apps/new
3. Example Application Settings for localhost:
    * **Name:** My Web App
    * **Base URIs:** http://localhost:4180/
    * **Login redirect URIs:** http://localhost:4180/oauth2/callback
    * **Logout redirect URIs:** http://localhost:4180/
    * **Group assignments:** `Everyone`
    * **Grant type allowed:** `Authorization Code` and `Refresh Token`
4. Make note of the `Client ID` and `Client secret`, they are needed in a future step
5. Make note of the **default** Authorization Server Issuer URI from: https://$\{your-okta-domain\}/admin/oauth2/as
6. Example config file `/etc/localhost.cfg`
    ```shell
    provider = "oidc"
    redirect_url = "http://localhost:4180/oauth2/callback"
    oidc_issuer_url = "https://$\{your-okta-domain\}/oauth2/default"
    upstreams = [
        "http://0.0.0.0:8080"
    ]
    email_domains = [
        "*"
    ]
    client_id = "XXX"
    client_secret = "YYY"
    pass_access_token = true
    cookie_secret = "ZZZ"
    cookie_secure = false
    skip_provider_button = true
    # Note: use the following for testing within a container
    # http_address = "0.0.0.0:4180"
    ```
7. Then you can start the oauth2-proxy with `./oauth2-proxy --config /etc/localhost.cfg`

#### Client authentication with a JWT assertion

Instead of a client secret, oauth2-proxy can authenticate at the token endpoint
with a JWT sent as the `client_assertion` parameter, as described in
[RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523). There are two ways to
provide that JWT, and they suit different identity providers:

| Option | Where the JWT comes from | Use when |
| --- | --- | --- |
| `--client-assertion-file` | signed by something else and read from file | the provider accepts assertions issued by a third party, such as Keycloak federated client authentication with a Kubernetes projected service account token |
| `--private-key-jwt-key-file` | signed by oauth2-proxy itself | the provider requires the assertion be signed by a key registered to the client, which is the `private_key_jwt` method of [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication) |

See [Keycloak OIDC](keycloak_oidc.md#usage) for a worked example of the first.
The rest of this section covers `private_key_jwt`.

#### private_key_jwt

With `private_key_jwt` you register a public key with the provider and oauth2-proxy
holds the matching private key. A fresh assertion is signed for every token
request, so no credential is ever stored by the provider and each assertion
carries a unique `jti`.

The signed assertion contains:

| Claim | Value |
| --- | --- |
| `iss`, `sub` | `--client-id` |
| `aud` | the token endpoint URL, or `--private-key-jwt-audience` when set |
| `exp` | now plus `--private-key-jwt-expire` (default `5m`, at most `1h`) |
| `iat`, `nbf` | the time the assertion was signed |
| `jti` | a fresh random value for every request |

The `kid` header is set when `--private-key-jwt-key-id` is given, which lets the
provider pick the right key when more than one is registered.

Both RSA and ECDSA keys are supported. `--private-key-jwt-signing-algorithm`
accepts `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`
and `ES512`, and must match the type of the key. It defaults to `RS256`.

This method is supported by the `oidc`, `keycloak-oidc`, `adfs`, `gitlab` and
`cidaas` providers. It is mutually exclusive with `--client-secret`,
`--client-secret-file` and `--client-assertion-file`.

##### Worked example with Okta

1. Generate an RSA key pair and convert the public half to a JWK. Keep
   `private.pem` for oauth2-proxy and give Okta only the public JWK.

    ```bash
    openssl genrsa -out private.pem 2048
    openssl rsa -in private.pem -pubout -out public.pem
    ```

2. In the Okta admin console, open your app under **Applications**, then
   **General** -> **Client Credentials** -> **Edit**
   * **Client authentication** 'Public key / Private key'
   * **Public keys** select **Add key**, paste the public JWK, and save
   * Note the **Key ID** Okta assigns, which becomes `--private-key-jwt-key-id`
   * No client secret is generated, so `--client-secret` can be dropped

3. Start oauth2-proxy against the key:

    ```
    --provider=oidc
    --oidc-issuer-url=https://<your-okta-domain>/oauth2/<authorization-server-id>
    --client-id=<your client's id>
    --private-key-jwt-key-file=/etc/oauth2-proxy/private.pem
    --private-key-jwt-key-id=<key id from Okta>
    ```

:::note
Okta rejects an assertion whose `jti` it has already seen, and any assertion
expiring more than an hour in the future. oauth2-proxy signs a fresh assertion
with a new `jti` for every token request, and `--private-key-jwt-expire` is
capped at `1h`, so both constraints are satisfied by default.
:::
