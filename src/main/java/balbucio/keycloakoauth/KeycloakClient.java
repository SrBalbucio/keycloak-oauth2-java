package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import okhttp3.FormBody;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.jetbrains.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * OAuth2/OIDC client (Authorization Code + PKCE) for one Keycloak realm.
 *
 * <p>One client serves several logins: the loopback callback server stays open
 * between them. Mirrors {@code KeycloakClient} in the Rust sibling library.
 */
public final class KeycloakClient implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(KeycloakClient.class);
    private static final int RANDOM_BYTES = 32;

    /** TTL of a login flow: {@code state}/{@code verifier} expire together (10 minutes). */
    static final Duration LOGIN_TTL = Duration.ofMinutes(10);

    private final KeycloakAuthConfig config;
    private final OkHttpClient http;

    private final Object endpointsLock = new Object();
    private volatile Endpoints endpointsCache;

    private final Object pendingLock = new Object();
    @Nullable
    private PendingAttempt pending;

    private final Object callbackLock = new Object();
    @Nullable
    private CallbackServer callbackServer;

    private static final class PendingAttempt {
        final String state;
        final String nonce;
        final String codeVerifier;
        final String redirectUri;
        final Instant createdAt;

        PendingAttempt(String state, String nonce, String codeVerifier, String redirectUri) {
            this.state = state;
            this.nonce = nonce;
            this.codeVerifier = codeVerifier;
            this.redirectUri = redirectUri;
            this.createdAt = Instant.now();
        }
    }

    public KeycloakClient(KeycloakAuthConfig config) {
        this(config, defaultHttpClient(config));
    }

    /** Package-private for tests: allows injecting an HTTP client pointed elsewhere. */
    KeycloakClient(KeycloakAuthConfig config, OkHttpClient http) {
        this.config = config;
        this.http = http;
    }

    static OkHttpClient defaultHttpClient(KeycloakAuthConfig config) {
        long timeoutMs = config.getHttpTimeout().toMillis();
        return new OkHttpClient.Builder()
                .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .writeTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .build();
    }

    public static KeycloakAuthConfig.Builder builder() {
        return KeycloakAuthConfig.builder();
    }

    /**
     * Full login: starts the callback server, opens the browser and waits for
     * the user to authenticate. If the browser cannot be opened, the URL is
     * printed to stderr and the flow continues.
     */
    public Session login() throws KeycloakException {
        LoginFlow flow = beginLogin();
        Session.openBrowserLenient(flow.getUrl());
        return completeLogin(flow);
    }

    /**
     * First half of the login, without opening a browser: starts the callback
     * server, registers the (single-use) attempt and returns the authorization URL.
     */
    public LoginFlow beginLogin() throws CallbackException {
        ensureCallbackServer();
        CallbackServer server;
        synchronized (callbackLock) {
            server = callbackServer;
        }
        server.drain();

        String redirectUri = "http://localhost:" + server.getPort() + config.getRedirectPath();
        String state = randomToken();
        String nonce = randomToken();
        String codeVerifier = PkceUtil.generateCodeVerifier();
        String codeChallenge = PkceUtil.generateCodeChallenge(codeVerifier);
        String url = buildAuthorizationUrl(state, nonce, codeChallenge, redirectUri);
        synchronized (pendingLock) {
            pending = new PendingAttempt(state, nonce, codeVerifier, redirectUri);
        }
        return new LoginFlow(url, redirectUri, state);
    }

    /**
     * Second half of the login: waits for the browser callback, validates the
     * {@code state} (single-use, with TTL), exchanges the code for tokens and
     * validates the ID token.
     */
    public Session completeLogin(LoginFlow flow) throws KeycloakException {
        final PendingAttempt attempt;
        synchronized (pendingLock) {
            if (pending == null || !pending.state.equals(flow.state)) {
                throw new InvalidStateException();
            }
            attempt = pending;
            pending = null;
        }
        if (Duration.between(attempt.createdAt, Instant.now()).compareTo(LOGIN_TTL) > 0) {
            throw new LoginExpiredException();
        }

        CallbackServer server;
        synchronized (callbackLock) {
            server = callbackServer;
        }
        if (server == null || server.isClosed()) {
            throw new CallbackException("servidor de callback não está ativo");
        }

        Duration timeout = config.getCallbackTimeout();
        long timeoutSecs = timeout.getSeconds();
        Instant deadline = Instant.now().plus(timeout);

        final String code;
        while (true) {
            Duration remaining = Duration.between(Instant.now(), deadline);
            if (remaining.isNegative() || remaining.isZero()) {
                throw new CallbackTimeoutException(timeoutSecs);
            }
            CallbackServer.QueuedRequest request = server.take(remaining.toMillis(), TimeUnit.MILLISECONDS);
            if (request == null) {
                throw new CallbackTimeoutException(timeoutSecs);
            }

            CallbackServer.CallbackRequest callback = request.request;
            if (!config.getRedirectPath().equals(callback.path)) {
                request.answer(404, CallbackServer.errorPage("not_found", "Caminho de callback desconhecido."));
                continue;
            }

            Map<String, String> query = callback.query;
            String error = query.get("error");
            if (error != null) {
                String description = query.getOrDefault("error_description", "");
                request.answer(400, CallbackServer.errorPage(error, description));
                throw new AuthorizationRejectedException(error, description);
            }

            String callbackCode = query.get("code");
            String callbackState = query.get("state");
            if (callbackCode == null || callbackState == null) {
                request.answer(400, CallbackServer.errorPage(
                        "invalid_request", "Parâmetros code e state são obrigatórios."));
                continue;
            }

            if (!attempt.state.equals(callbackState)) {
                request.answer(400, CallbackServer.errorPage(
                        "invalid_state", "state desconhecido ou já utilizado; inicie o login novamente."));
                continue;
            }

            request.answer(200, CallbackServer.successPage());
            code = callbackCode;
            break;
        }

        TokenData tokens = exchangeCodeAt(code, attempt.codeVerifier, attempt.redirectUri);
        return sessionFromTokens(tokens, attempt.nonce);
    }

    /**
     * Exchanges an authorization code for tokens (PKCE). Public for custom flows
     * (e.g. a callback received via deep link instead of the loopback server);
     * uses the {@code redirect_uri} of the configuration.
     */
    public TokenData exchangeCode(String code, String codeVerifier) throws KeycloakException {
        return exchangeCodeAt(code, codeVerifier, config.getRedirectUri());
    }

    TokenData exchangeCodeAt(String code, String codeVerifier, String redirectUri) throws KeycloakException {
        FormBody form = new FormBody.Builder()
                .add("grant_type", "authorization_code")
                .add("code", code)
                .add("redirect_uri", redirectUri)
                .add("client_id", config.getClientId())
                .add("code_verifier", codeVerifier)
                .build();
        return finishTokenResponse(postToken(form));
    }

    /**
     * Renews tokens via {@code refresh_token} (public client: only {@code client_id}).
     * The old {@code refresh_token} and {@code id_token} are preserved when the
     * response omits them.
     *
     * @throws IllegalArgumentException if the tokens carry no refresh token
     */
    public TokenData refreshTokens(TokenData tokens) throws KeycloakException {
        if (tokens == null || tokens.getRefreshToken() == null || tokens.getRefreshToken().isEmpty()) {
            throw new KeycloakException("resposta de token inválida: tokens sem refresh_token não podem ser renovados");
        }
        FormBody form = new FormBody.Builder()
                .add("grant_type", "refresh_token")
                .add("client_id", config.getClientId())
                .add("refresh_token", tokens.getRefreshToken())
                .build();
        TokenData renewed = finishTokenResponse(postToken(form));
        String refreshToken = renewed.getRefreshToken() != null ? renewed.getRefreshToken() : tokens.getRefreshToken();
        String idToken = renewed.getIdToken() != null ? renewed.getIdToken() : tokens.getIdToken();
        if (refreshToken == renewed.getRefreshToken() && idToken == renewed.getIdToken()) {
            return renewed;
        }
        IdTokenData claims = idToken == renewed.getIdToken()
                ? renewed.getIdTokenData()
                : decodeClaimsQuietly(idToken);
        return new TokenData(renewed.getAccessToken(), refreshToken, idToken,
                renewed.getExpiresIn(), renewed.getRefreshExpiresIn(), renewed.getTokenType(),
                renewed.getScope(), renewed.getSessionState(), renewed.getExpiresAt(), claims);
    }

    /** Queries the {@code userinfo} endpoint with the given access token. */
    public UserInfo userinfo(String accessToken) throws KeycloakException {
        Endpoints endpoints = endpoints();
        if (endpoints.getUserinfo() == null) {
            throw new DiscoveryException("realm não expõe userinfo_endpoint");
        }
        Request request = new Request.Builder()
                .url(endpoints.getUserinfo())
                .header("Authorization", "Bearer " + accessToken)
                .get()
                .build();
        final int status;
        final String body;
        try (Response response = http.newCall(request).execute()) {
            status = response.code();
            ResponseBody responseBody = response.body();
            body = responseBody != null ? responseBody.string() : "";
        } catch (IOException e) {
            throw new KeycloakException("falha de rede: " + e.getMessage(), e);
        }
        if (status < 200 || status >= 300) {
            throw new UserInfoException(status, body);
        }
        try {
            return UserInfo.fromJson(JsonSupport.MAPPER.readTree(body));
        } catch (IOException e) {
            throw new KeycloakException("resposta de token inválida: userinfo inválido: " + e.getMessage(), e);
        }
    }

    /**
     * Builds the RP-initiated logout URL ({@code end_session_endpoint}) without
     * opening a browser. {@link Session#logout(String)} does the full path.
     */
    public String endSessionUrl(@Nullable String idTokenHint, @Nullable String postLogoutRedirectUri) {
        Endpoints endpoints = endpoints();
        String base = endpoints.getEndSession();
        if (base == null) {
            base = Endpoints.stripTrailingSlash(endpoints.getIssuer()) + "/protocol/openid-connect/logout";
        }
        StringBuilder query = new StringBuilder();
        if (idTokenHint != null) {
            appendQuery(query, "id_token_hint", idTokenHint);
        }
        if (postLogoutRedirectUri != null) {
            appendQuery(query, "post_logout_redirect_uri", postLogoutRedirectUri);
        }
        return query.length() == 0 ? base : base + "?" + query;
    }

    /**
     * Effective OIDC endpoints: cached discovery or, on failure/disabled, the
     * ones derived from {@code baseUrl}/{@code realm}.
     */
    public Endpoints endpoints() {
        if (!config.isUseDiscovery()) {
            return Endpoints.derived(config.getBaseUrl(), config.getRealm());
        }
        Endpoints cached = endpointsCache;
        if (cached != null) {
            return cached;
        }
        synchronized (endpointsLock) {
            if (endpointsCache != null) {
                return endpointsCache;
            }
            try {
                OidcDiscovery document = OidcDiscovery.fetch(http, config.getIssuer());
                Endpoints endpoints = Endpoints.fromDiscovery(document);
                endpointsCache = endpoints;
                return endpoints;
            } catch (DiscoveryException e) {
                LOG.warn("descoberta OIDC falhou ({}); usando endpoints derivados de base_url/realm", e.getMessage());
                Endpoints derived = Endpoints.derived(config.getBaseUrl(), config.getRealm());
                // Cache only the discovery-success case is Rust behavior; on failure
                // Rust retries discovery per call but the derived answer is stable.
                return derived;
            }
        }
    }

    /** Stops the loopback callback server, if running. */
    @Override
    public void close() {
        synchronized (callbackLock) {
            if (callbackServer != null) {
                callbackServer.close();
                callbackServer = null;
            }
        }
    }

    private Session sessionFromTokens(TokenData tokens, String nonce) throws InvalidIdTokenException {
        IdTokenData claims = null;
        if (tokens.getIdToken() != null) {
            claims = IdTokenData.fromJwt(tokens.getIdToken());
            if (config.isValidateIdToken()) {
                claims.validate(endpoints().getIssuer(), config.getClientId(), nonce,
                        config.getIdTokenLeeway().getSeconds());
            }
        }
        return new Session(this, tokens, claims);
    }

    @Nullable
    private static IdTokenData decodeClaimsQuietly(@Nullable String idToken) {
        if (idToken == null) {
            return null;
        }
        try {
            return IdTokenData.fromJwt(idToken);
        } catch (InvalidIdTokenException e) {
            return null;
        }
    }

    private void ensureCallbackServer() throws CallbackException {
        synchronized (callbackLock) {
            if (config.getRedirectPort() == 0 || callbackServer == null || callbackServer.isClosed()) {
                callbackServer = CallbackServer.bind(config.getRedirectPort());
            }
        }
    }

    private String buildAuthorizationUrl(String state, String nonce, String codeChallenge, String redirectUri) {
        StringBuilder sb = new StringBuilder(endpoints().getAuthorization());
        sb.append("?client_id=").append(urlEncode(config.getClientId()));
        sb.append("&response_type=code");
        sb.append("&redirect_uri=").append(urlEncode(redirectUri));
        sb.append("&scope=").append(urlEncode(config.getScope()));
        sb.append("&state=").append(urlEncode(state));
        sb.append("&nonce=").append(urlEncode(nonce));
        sb.append("&code_challenge=").append(urlEncode(codeChallenge));
        sb.append("&code_challenge_method=S256");
        return sb.toString();
    }

    private Response postToken(FormBody form) throws KeycloakException {
        Request request = new Request.Builder()
                .url(endpoints().getToken())
                .post(form)
                .addHeader("Content-Type", "application/x-www-form-urlencoded")
                .build();
        try {
            return http.newCall(request).execute();
        } catch (IOException e) {
            throw new KeycloakException("falha de rede: " + e.getMessage(), e);
        }
    }

    private TokenData finishTokenResponse(Response response) throws KeycloakException {
        final int status;
        final String body;
        try (Response resp = response) {
            status = resp.code();
            ResponseBody responseBody = resp.body();
            body = responseBody != null ? responseBody.string() : "";
        } catch (IOException e) {
            throw new KeycloakException("falha de rede: " + e.getMessage(), e);
        }
        if (status < 200 || status >= 300) {
            throw TokenRejectedException.fromResponse(status, body);
        }
        if (body.isEmpty()) {
            throw new KeycloakException("resposta de token inválida: esperado JSON com access_token: corpo vazio");
        }
        final JsonNode node;
        try {
            node = JsonSupport.MAPPER.readTree(body);
        } catch (IOException e) {
            throw new KeycloakException("resposta de token inválida: esperado JSON com access_token: " + e.getMessage(), e);
        }
        TokenData tokens = TokenData.fromJson(node);
        if (tokens == null) {
            throw new KeycloakException("resposta de token inválida: esperado JSON com access_token");
        }
        return tokens;
    }

    private static String randomToken() {
        byte[] bytes = new byte[RANDOM_BYTES];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void appendQuery(StringBuilder query, String key, String value) {
        if (query.length() > 0) {
            query.append('&');
        }
        query.append(key).append('=').append(urlEncode(value));
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("UTF-8 not supported", e);
        }
    }
}
