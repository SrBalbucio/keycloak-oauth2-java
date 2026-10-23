package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import org.jetbrains.annotations.Nullable;

/**
 * Handles the OAuth2 callback: validates state, exchanges the authorization code for tokens
 * via the Keycloak token endpoint, and returns a success or error page.
 *
 * @deprecated since 2.0.0; use {@link KeycloakClient} ({@code login()} or
 * {@code beginLogin()}/{@code completeLogin()}), which owns the loopback server.
 * Removal planned for 3.0.0.
 */
@Deprecated
public class CallbackHandler {

    private final KeycloakAuthProvider provider;

    public CallbackHandler(KeycloakAuthProvider provider) {
        this.provider = provider;
    }

    /**
     * Handles GET /callback. Query params: code, state (on success) or error, error_description (on error).
     * Exchanges code for tokens and returns a result containing the HTML page and, on success, the tokens.
     *
     * @deprecated use {@link KeycloakClient#completeLogin(LoginFlow)}
     */
    @Deprecated
    public CallbackResult handleCallback(String code, String state, String error, String errorDescription) {
        KeycloakAuthConfig config = provider.getConfig();

        if (error != null) {
            String html = CallbackServer.errorPage(error, errorDescription != null ? errorDescription : "");
            return CallbackResult.error(error, errorDescription, html);
        }

        if (code == null || code.isEmpty() || state == null || state.isEmpty()) {
            String html = CallbackServer.errorPage("invalid_request", "Missing code or state parameter.");
            return CallbackResult.error("invalid_request", "Missing code or state parameter.", html);
        }

        String codeVerifier = provider.consumeCodeVerifierForState(state);
        if (codeVerifier == null) {
            String html = CallbackServer.errorPage("invalid_state", "Unknown or already used state. Please start the login again.");
            return CallbackResult.error("invalid_state", "Unknown or already used state. Please start the login again.", html);
        }

        try {
            TokenData tokens = provider.getClient().exchangeCodeAt(code, codeVerifier, config.getRedirectUri());
            JsonNode json = tokenJson(tokens);
            String html = buildSuccessPage(null);
            return CallbackResult.success(json, html);
        } catch (KeycloakException e) {
            String html = CallbackServer.errorPage("token_exchange_failed", e.getMessage());
            return CallbackResult.error("token_exchange_failed", e.getMessage(), html);
        }
    }

    private static JsonNode tokenJson(TokenData tokens) throws KeycloakException {
        try {
            com.fasterxml.jackson.databind.node.ObjectNode node = JsonSupport.MAPPER.createObjectNode();
            node.put("access_token", tokens.getAccessToken());
            if (tokens.getRefreshToken() != null) {
                node.put("refresh_token", tokens.getRefreshToken());
            }
            if (tokens.getIdToken() != null) {
                node.put("id_token", tokens.getIdToken());
            }
            if (tokens.getExpiresIn() != null) {
                node.put("expires_in", tokens.getExpiresIn());
            }
            if (tokens.getRefreshExpiresIn() != null) {
                node.put("refresh_expires_in", tokens.getRefreshExpiresIn());
            }
            if (tokens.getTokenType() != null) {
                node.put("token_type", tokens.getTokenType());
            }
            if (tokens.getScope() != null) {
                node.put("scope", tokens.getScope());
            }
            if (tokens.getSessionState() != null) {
                node.put("session_state", tokens.getSessionState());
            }
            return node;
        } catch (Exception e) {
            throw new KeycloakException("resposta de token inválida: " + e.getMessage(), e);
        }
    }

    private static String buildSuccessPage(@Nullable JsonNode json) {
        // devMode was removed in 2.0.0: tokens are never rendered into the page.
        if (json == null) {
            return CallbackServer.successPage();
        }
        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>Login successful</title></head><body>");
        html.append("<h1>Login successful</h1>");
        html.append("<p>You can close this page.</p>");
        html.append("<pre style=\"background:#f5f5f5;padding:1em;overflow:auto;\">");
        html.append(CallbackServer.escapeHtml(json.toString()));
        html.append("</pre>");
        html.append("</body></html>");
        return html.toString();
    }
}
