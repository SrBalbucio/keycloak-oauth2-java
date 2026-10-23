package balbucio.keycloakoauth;

import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Testes de integração sobre MockWebServer — nada de rede externa (paridade com tests/oidc_flow.rs).
 */
class OidcFlowTest {

    private static final String REALM = "test";
    private static final String CLIENT_ID = "test-app";
    private static final String TOKEN_PATH = "/realms/test/protocol/openid-connect/token";

    private MockWebServer server;
    private KeycloakClient client;

    @BeforeEach
    void setUp() throws Exception {
        server = new MockWebServer();
        server.start();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (client != null) {
            client.close();
        }
        server.shutdown();
    }

    private KeycloakClient testClient(Duration callbackTimeout, boolean useDiscovery) {
        KeycloakAuthConfig config = KeycloakAuthConfig.builder()
                .baseUrl(base())
                .realm(REALM)
                .clientId(CLIENT_ID)
                .redirectPort(0)
                .useDiscovery(useDiscovery)
                .callbackTimeout(callbackTimeout)
                .build();
        client = new KeycloakClient(config);
        return client;
    }

    private String base() {
        return "http://" + server.getHostName() + ":" + server.getPort();
    }

    private String issuer() {
        return base() + "/realms/" + REALM;
    }

    private static String b64url(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String fakeIdToken(String issuer, String nonce) {
        long now = System.currentTimeMillis() / 1000L;
        String claims = "{"
                + "\"iss\":\"" + issuer + "\","
                + "\"aud\":\"" + CLIENT_ID + "\","
                + "\"sub\":\"user-1\","
                + "\"exp\":" + (now + 600) + ","
                + "\"iat\":" + now + ","
                + "\"nonce\":\"" + nonce + "\","
                + "\"preferred_username\":\"joao\""
                + "}";
        return b64url("{\"alg\":\"RS256\",\"typ\":\"JWT\"}") + "." + b64url(claims) + ".nao-verificado";
    }

    private String tokenBody(String issuer, String nonce) {
        return "{"
                + "\"access_token\":\"at-1\","
                + "\"refresh_token\":\"rt-1\","
                + "\"id_token\":\"" + fakeIdToken(issuer, nonce) + "\","
                + "\"token_type\":\"Bearer\","
                + "\"expires_in\":300,"
                + "\"scope\":\"openid profile\""
                + "}";
    }

    private static String queryParam(String url, String name) {
        String query = url.substring(url.indexOf('?') + 1);
        for (String pair : query.split("&")) {
            int idx = pair.indexOf('=');
            String key = idx >= 0 ? pair.substring(0, idx) : pair;
            if (key.equals(name)) {
                String value = idx >= 0 ? pair.substring(idx + 1) : "";
                try {
                    return java.net.URLDecoder.decode(value, "UTF-8");
                } catch (Exception e) {
                    return value;
                }
            }
        }
        return null;
    }

    private static void simulateBrowser(String redirectUri, String query) {
        new Thread(() -> {
            try {
                Thread.sleep(150);
                HttpURLConnection conn = (HttpURLConnection) new URL(redirectUri + "?" + query).openConnection();
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(5000);
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    while (reader.readLine() != null) {
                        // drain
                    }
                }
            } catch (Exception ignored) {
                // o teste observa o resultado pelo completeLogin
            }
        }, "simulated-browser").start();
    }

    private Dispatcher dispatcher(java.util.function.Function<RecordedRequest, MockResponse> handler) {
        return new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
                MockResponse response = handler.apply(request);
                return response != null ? response : new MockResponse().setResponseCode(404);
            }
        };
    }

    private MockResponse json(String body) {
        return new MockResponse().setResponseCode(200)
                .setHeader("Content-Type", "application/json")
                .setBody(body);
    }

    @Test
    void loginCompletoComCallbackEIdTokenValidados() throws Exception {
        KeycloakClient c = testClient(Duration.ofSeconds(5), false);
        LoginFlow flow = c.beginLogin();
        String nonce = queryParam(flow.getUrl(), "nonce");
        String state = queryParam(flow.getUrl(), "state");
        assertNotNull(nonce);
        assertNotNull(state);

        AtomicReference<String> nonceRef = new AtomicReference<>(nonce);
        server.setDispatcher(dispatcher(request -> {
            if ("POST".equals(request.getMethod()) && TOKEN_PATH.equals(request.getPath())) {
                String body = request.getBody().readUtf8();
                assertTrue(body.contains("grant_type=authorization_code"), body);
                assertTrue(body.contains("code_verifier="), body);
                return json(tokenBody(issuer(), nonceRef.get()));
            }
            return null;
        }));

        simulateBrowser(flow.getRedirectUri(), "code=abc123&state=" + state);
        Session session = c.completeLogin(flow);

        assertEquals("at-1", session.getTokens().getAccessToken());
        assertNotNull(session.getTokens().getExpiresAt());
        assertNotNull(session.getClaims());
        assertEquals(issuer(), session.getClaims().getIss());
        assertEquals("joao", session.getClaims().getPreferredUsername());
        assertEquals("user-1", session.getClaims().getSub());
    }

    @Test
    void stateInvalidoNaoConsomeOFluxo() throws Exception {
        KeycloakClient c = testClient(Duration.ofSeconds(5), false);
        LoginFlow flow = c.beginLogin();
        String nonce = queryParam(flow.getUrl(), "nonce");
        String state = queryParam(flow.getUrl(), "state");

        server.setDispatcher(dispatcher(request -> {
            if ("POST".equals(request.getMethod()) && TOKEN_PATH.equals(request.getPath())) {
                return json(tokenBody(issuer(), nonce));
            }
            return null;
        }));

        String redirectUri = flow.getRedirectUri();
        new Thread(() -> {
            try {
                Thread.sleep(100);
                get(redirectUri + "?code=x&state=errado");
                Thread.sleep(300);
                get(redirectUri + "?code=abc&state=" + state);
            } catch (Exception ignored) {
            }
        }, "simulated-browser").start();

        Session session = c.completeLogin(flow);
        assertEquals("at-1", session.getTokens().getAccessToken());
    }

    private static void get(String url) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(5000);
        // 400 (state inválido) precisa ler o error stream, senão o getInputStream lança
        // e a thread do navegador simulado morre antes do próximo request.
        java.io.InputStream stream = conn.getResponseCode() >= 400
                ? conn.getErrorStream() : conn.getInputStream();
        if (stream == null) {
            return;
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            while (reader.readLine() != null) {
                // drain
            }
        }
    }

    @Test
    void fluxoSoAceitaUmUso() throws Exception {
        KeycloakClient c = testClient(Duration.ofMillis(300), false);
        LoginFlow flow = c.beginLogin();
        assertThrows(CallbackTimeoutException.class, () -> c.completeLogin(flow));
        assertThrows(InvalidStateException.class, () -> c.completeLogin(flow));
    }

    @Test
    void descobertaOidcSobrescreveEndpointsECacha() throws Exception {
        server.setDispatcher(dispatcher(request -> {
            if ("GET".equals(request.getMethod())
                    && "/realms/test/.well-known/openid-configuration".equals(request.getPath())) {
                return json("{"
                        + "\"issuer\":\"" + issuer() + "\","
                        + "\"authorization_endpoint\":\"" + base() + "/autorizar\","
                        + "\"token_endpoint\":\"" + base() + "/tokenizar\","
                        + "\"userinfo_endpoint\":\"" + base() + "/quem\","
                        + "\"end_session_endpoint\":\"" + base() + "/sair\","
                        + "\"jwks_uri\":\"" + base() + "/chaves\""
                        + "}");
            }
            return null;
        }));

        KeycloakClient c = testClient(Duration.ofSeconds(5), true);
        Endpoints first = c.endpoints();
        Endpoints second = c.endpoints();
        assertEquals(first, second);
        assertEquals(base() + "/autorizar", first.getAuthorization());
        assertEquals(base() + "/tokenizar", first.getToken());
        assertEquals(base() + "/sair", first.getEndSession());
    }

    @Test
    void falhaDeDescobertaCaiNosEndpointsDerivados() throws Exception {
        server.setDispatcher(dispatcher(request -> {
            if ("GET".equals(request.getMethod())
                    && "/realms/test/.well-known/openid-configuration".equals(request.getPath())) {
                return new MockResponse().setResponseCode(500);
            }
            return null;
        }));

        KeycloakClient c = testClient(Duration.ofSeconds(5), true);
        Endpoints endpoints = c.endpoints();
        assertEquals(base() + "/realms/test/protocol/openid-connect/auth", endpoints.getAuthorization());
    }

    @Test
    void trocaDeCodigoRejeitadaViraErroTipado() throws Exception {
        server.setDispatcher(dispatcher(request -> {
            if ("POST".equals(request.getMethod()) && TOKEN_PATH.equals(request.getPath())) {
                return new MockResponse().setResponseCode(400)
                        .setHeader("Content-Type", "application/json")
                        .setBody("{\"error\":\"invalid_grant\",\"error_description\":\"Code not valid\"}");
            }
            return null;
        }));

        KeycloakClient c = testClient(Duration.ofSeconds(5), false);
        TokenRejectedException err = assertThrows(TokenRejectedException.class,
                () -> c.exchangeCode("bad", "verifier"));
        assertEquals(400, err.getStatus());
        assertEquals("invalid_grant", err.getError());
        assertEquals("Code not valid", err.getErrorDescription());
    }

    @Test
    void refreshPreservaTokensOmitidos() throws Exception {
        KeycloakClient c = testClient(Duration.ofSeconds(5), false);
        LoginFlow flow = c.beginLogin();
        String nonce = queryParam(flow.getUrl(), "nonce");
        String state = queryParam(flow.getUrl(), "state");

        server.setDispatcher(dispatcher(request -> {
            if ("POST".equals(request.getMethod()) && TOKEN_PATH.equals(request.getPath())) {
                String body = request.getBody().readUtf8();
                if (body.contains("grant_type=refresh_token")) {
                    return json("{\"access_token\":\"at-2\",\"token_type\":\"Bearer\",\"expires_in\":300}");
                }
                return json(tokenBody(issuer(), nonce));
            }
            return null;
        }));

        simulateBrowser(flow.getRedirectUri(), "code=abc&state=" + state);
        Session session = c.completeLogin(flow);
        session.refresh();

        assertEquals("at-2", session.getTokens().getAccessToken());
        assertEquals("rt-1", session.getTokens().getRefreshToken());
        assertNotNull(session.getTokens().getIdToken());
    }

    @Test
    void userinfoConsultaComBearer() throws Exception {
        server.setDispatcher(dispatcher(request -> {
            if ("GET".equals(request.getMethod())
                    && "/realms/test/protocol/openid-connect/userinfo".equals(request.getPath())) {
                assertEquals("Bearer at-1", request.getHeader("Authorization"));
                return json("{"
                        + "\"sub\":\"user-1\","
                        + "\"preferred_username\":\"joao\","
                        + "\"email\":\"joao@example.com\","
                        + "\"custom_claim\":{\"a\":1}"
                        + "}");
            }
            return null;
        }));

        KeycloakClient c = testClient(Duration.ofSeconds(5), false);
        UserInfo info = c.userinfo("at-1");
        assertEquals("user-1", info.getSub());
        assertEquals("joao", info.getPreferredUsername());
        assertEquals(1, info.getExtra().get("custom_claim").get("a").asInt());
    }

    @Test
    void endSessionUrlMontaParametros() {
        KeycloakClient c = testClient(Duration.ofSeconds(5), false);
        assertEquals(
                "https://auth.test/realms/hyper/protocol/openid-connect/logout"
                        .replace("https://auth.test", base()).replace("/realms/hyper", "/realms/test")
                        + "?id_token_hint=id-1&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fbye",
                c.endSessionUrl("id-1", "http://localhost:8765/bye"));
        assertEquals(base() + "/realms/test/protocol/openid-connect/logout", c.endSessionUrl(null, null));
    }
}
