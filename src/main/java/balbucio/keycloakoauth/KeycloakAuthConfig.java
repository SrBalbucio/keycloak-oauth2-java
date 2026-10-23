package balbucio.keycloakoauth;

import lombok.Value;

import java.time.Duration;

/**
 * Configuration for the Keycloak OAuth2 client (Authorization Code + PKCE).
 *
 * <p>Since 2.0.0 the optional settings mirror the Rust sibling library:
 * {@code redirectPath}, {@code httpTimeout}, {@code callbackTimeout},
 * {@code useDiscovery}, {@code validateIdToken} and {@code idTokenLeeway}.
 * {@code devMode} never had an effect outside the deprecated callback handler
 * (it dumped raw token JSON into the success page) and was removed in 2.0.0.
 *
 * <p>Note the builder is hand-written (the generated builder is nested inside
 * this file): Lombok creates the builder type, and {@link Builder#build()}
 * validates before constructing, mirroring
 * {@code KeycloakClientBuilder::build} in Rust. Configuration errors are
 * programming errors, so they fail fast with
 * {@link IllegalArgumentException} (unchecked).
 */
@Value
public class KeycloakAuthConfig {

    /** Base URL of the Keycloak server (e.g. http://localhost:8080). */
    String baseUrl;

    /** Realm name (e.g. master or myrealm). */
    String realm;

    /** Keycloak client ID (public client). */
    String clientId;

    /** Port for the local callback server; {@code 0} picks an ephemeral port per login. */
    int redirectPort;

    /** OAuth2 scope. */
    String scope;

    /** Callback path (must start with '/'); must match the client in Keycloak. */
    String redirectPath;

    /** Timeout of the HTTP calls to Keycloak (token, userinfo, discovery). */
    Duration httpTimeout;

    /** Maximum time waiting for the browser callback. */
    Duration callbackTimeout;

    /** Whether to use OIDC discovery, falling back to derived endpoints on failure. */
    boolean useDiscovery;

    /** Whether to validate ID token claims (iss/aud/exp/nonce). */
    boolean validateIdToken;

    /** Clock tolerance applied to the ID token {@code exp} validation. */
    Duration idTokenLeeway;

    KeycloakAuthConfig(String baseUrl, String realm, String clientId, int redirectPort,
                       String scope, String redirectPath, Duration httpTimeout,
                       Duration callbackTimeout, boolean useDiscovery, boolean validateIdToken,
                       Duration idTokenLeeway) {
        this.baseUrl = baseUrl;
        this.realm = realm;
        this.clientId = clientId;
        this.redirectPort = redirectPort;
        this.scope = scope;
        this.redirectPath = redirectPath;
        this.httpTimeout = httpTimeout;
        this.callbackTimeout = callbackTimeout;
        this.useDiscovery = useDiscovery;
        this.validateIdToken = validateIdToken;
        this.idTokenLeeway = idTokenLeeway;
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Expected issuer of the realm: {@code {baseUrl}/realms/{realm}}. */
    public String getIssuer() {
        return Endpoints.stripTrailingSlash(baseUrl) + "/realms/" + realm;
    }

    /**
     * Builds the redirect URI for this config:
     * {@code http://localhost:{redirectPort}{redirectPath}}.
     */
    public String getRedirectUri() {
        return "http://localhost:" + redirectPort + redirectPath;
    }

    /**
     * Builds the authorization endpoint URL (without query string).
     * Derived endpoint; the client may use the discovered one instead.
     */
    public String getAuthorizationEndpoint() {
        return getIssuer() + "/protocol/openid-connect/auth";
    }

    /**
     * Builds the token endpoint URL.
     * Derived endpoint; the client may use the discovered one instead.
     */
    public String getTokenEndpoint() {
        return getIssuer() + "/protocol/openid-connect/token";
    }

    /** Hand-written builder with the same validation as the Rust builder. */
    public static class Builder {

        private String baseUrl = "http://localhost:8080";
        private String realm = "master";
        private String clientId;
        private int redirectPort = 8765;
        private String scope = "openid";
        private String redirectPath = "/callback";
        private Duration httpTimeout = Duration.ofSeconds(15);
        private Duration callbackTimeout = Duration.ofMinutes(5);
        private boolean useDiscovery = true;
        private boolean validateIdToken = true;
        private Duration idTokenLeeway = Duration.ofSeconds(30);

        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        public Builder realm(String realm) {
            this.realm = realm;
            return this;
        }

        public Builder clientId(String clientId) {
            this.clientId = clientId;
            return this;
        }

        public Builder redirectPort(int redirectPort) {
            this.redirectPort = redirectPort;
            return this;
        }

        public Builder scope(String scope) {
            this.scope = scope;
            return this;
        }

        public Builder redirectPath(String redirectPath) {
            this.redirectPath = redirectPath;
            return this;
        }

        public Builder httpTimeout(Duration httpTimeout) {
            this.httpTimeout = httpTimeout;
            return this;
        }

        public Builder callbackTimeout(Duration callbackTimeout) {
            this.callbackTimeout = callbackTimeout;
            return this;
        }

        public Builder useDiscovery(boolean useDiscovery) {
            this.useDiscovery = useDiscovery;
            return this;
        }

        public Builder validateIdToken(boolean validateIdToken) {
            this.validateIdToken = validateIdToken;
            return this;
        }

        public Builder idTokenLeeway(Duration idTokenLeeway) {
            this.idTokenLeeway = idTokenLeeway;
            return this;
        }

        /**
         * Validates the configuration and builds it.
         *
         * @throws IllegalArgumentException if a field is invalid (unchecked on purpose:
         *                                  configuration errors are programming errors, and a
         *                                  builder {@code build()} cannot declare checked exceptions)
         */
        public KeycloakAuthConfig build() {
            if (baseUrl == null || baseUrl.trim().isEmpty()) {
                throw new IllegalArgumentException("configuração inválida: base_url vazio");
            }
            if (!baseUrl.startsWith("http://") && !baseUrl.startsWith("https://")) {
                throw new IllegalArgumentException(
                        "configuração inválida: base_url precisa começar com http:// ou https://");
            }
            if (realm == null || realm.trim().isEmpty()) {
                throw new IllegalArgumentException("configuração inválida: realm vazio");
            }
            if (clientId == null || clientId.trim().isEmpty()) {
                throw new IllegalArgumentException("configuração inválida: client_id é obrigatório");
            }
            if (redirectPath == null || redirectPath.isEmpty() || !redirectPath.startsWith("/")) {
                throw new IllegalArgumentException(
                        "configuração inválida: redirect_path precisa começar com '/'");
            }
            return new KeycloakAuthConfig(baseUrl, realm, clientId, redirectPort,
                    scope, redirectPath, httpTimeout, callbackTimeout,
                    useDiscovery, validateIdToken, idTokenLeeway);
        }
    }
}
