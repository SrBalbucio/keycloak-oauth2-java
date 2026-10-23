package balbucio.keycloakoauth;

import lombok.Getter;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Starts the OAuth2 Authorization Code + PKCE flow: generates state and PKCE,
 * stores code_verifier by state, builds the Keycloak authorization URL, and opens the browser.
 *
 * @deprecated since 2.0.0; use {@link KeycloakClient} ({@code login()},
 * {@code beginLogin()}/{@code completeLogin()}). Removal planned for 3.0.0.
 */
@Deprecated
@Getter
public class KeycloakAuthProvider {

    private static final int STATE_BYTES = 32;

    private final KeycloakAuthConfig config;
    /**
     * -- GETTER --
     *  Returns the storage map (state -> code_verifier) for use by the callback handler.
     */
    private final ConcurrentHashMap<String, String> stateToCodeVerifier = new ConcurrentHashMap<>();
    private final KeycloakClient client;

    public KeycloakAuthProvider(KeycloakAuthConfig config) {
        this.config = config;
        this.client = new KeycloakClient(config);
    }

    /** The underlying 2.0 client backing this legacy provider. */
    public KeycloakClient getClient() {
        return client;
    }

    /**
     * Generates state and PKCE, stores code_verifier, builds the authorization URL and opens the default browser.
     * The redirect will hit the callback server; the callback must use the same provider to retrieve the code_verifier.
     *
     * @return Authorization URL
     * @deprecated use {@link KeycloakClient#login()} or {@link KeycloakClient#beginLogin()}
     */
    @Deprecated
    public String startLogin() {
        String state = generateState();
        String codeVerifier = PkceUtil.generateCodeVerifier();
        String codeChallenge = PkceUtil.generateCodeChallenge(codeVerifier);
        stateToCodeVerifier.put(state, codeVerifier);

        String authUrl = buildAuthorizationUrl(state, codeChallenge);
        Session.openBrowserLenient(authUrl);
        return authUrl;
    }

    /**
     * Retrieves and removes the code_verifier for the given state. Returns null if state is unknown or already used.
     *
     * @deprecated the new flow keeps the verifier inside {@link LoginFlow}/{@link KeycloakClient}
     */
    @Deprecated
    public String consumeCodeVerifierForState(String state) {
        return stateToCodeVerifier.remove(state);
    }

    /**
     * Refreshes the access token using the refresh token from the given TokenData.
     * Calls the Keycloak token endpoint with grant_type=refresh_token (public client: client_id only).
     *
     * @param tokenData the current tokens, must contain a non-null refresh token
     * @return new TokenData with the refreshed access token (and possibly a new refresh token)
     * @throws IllegalArgumentException if tokenData or its refresh token is null
     * @throws IOException              if the token request fails (e.g. refresh token expired, network error)
     * @deprecated use {@link KeycloakClient#refreshTokens(TokenData)} or {@link Session#refresh()}
     */
    @Deprecated
    public TokenData refreshTokens(TokenData tokenData) throws IOException {
        if (tokenData == null) {
            throw new IllegalArgumentException("TokenData must not be null");
        }
        String refreshToken = tokenData.getRefreshToken();
        if (refreshToken == null || refreshToken.isEmpty()) {
            throw new IllegalArgumentException("TokenData must contain a refresh token");
        }
        try {
            return client.refreshTokens(tokenData);
        } catch (KeycloakException e) {
            throw new IOException(e.getMessage(), e);
        }
    }

    private String generateState() {
        SecureRandom random = new SecureRandom();
        byte[] bytes = new byte[STATE_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String buildAuthorizationUrl(String state, String codeChallenge) {
        StringBuilder sb = new StringBuilder(config.getAuthorizationEndpoint());
        sb.append("?response_type=code");
        sb.append("&client_id=").append(urlEncode(config.getClientId()));
        sb.append("&redirect_uri=").append(urlEncode(config.getRedirectUri()));
        sb.append("&scope=").append(urlEncode(config.getScope()));
        sb.append("&state=").append(urlEncode(state));
        sb.append("&code_challenge=").append(urlEncode(codeChallenge));
        sb.append("&code_challenge_method=S256");
        return sb.toString();
    }

    private static String urlEncode(String value) {
        try {
            return java.net.URLEncoder.encode(value, "UTF-8").replace("+", "%20");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException("UTF-8 not supported", e);
        }
    }
}
