package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import lombok.Value;
import org.jetbrains.annotations.Nullable;

import java.time.Instant;

/**
 * Parsed token response from the OAuth2/OpenID Connect token endpoint.
 * Contains the main fields returned by Keycloak (and standard OAuth2).
 * The library never persists tokens: keep them wherever fits the application
 * (on desktop, the OS secure storage).
 */
@Value
public class TokenData {

    /** Access token (JWT) to use for API calls. */
    String accessToken;

    /** Refresh token; may be null if not returned. */
    @Nullable
    String refreshToken;

    /** ID token (JWT); typically present when scope includes openid. */
    @Nullable
    String idToken;

    /** Lifetime of the access token in seconds. */
    @Nullable
    Integer expiresIn;

    /** Lifetime of the refresh token in seconds (Keycloak). */
    @Nullable
    Integer refreshExpiresIn;

    /** Token type, usually "Bearer". */
    @Nullable
    String tokenType;

    /** Granted scope(s). */
    @Nullable
    String scope;

    /** Keycloak {@code session_state} (opaque); may be null. */
    @Nullable
    String sessionState;

    /** Estimated expiration instant of the access token ({@code now + expiresIn}); null when unknown. */
    @Nullable
    Instant expiresAt;

    /** Parsed ID token claims. Null if no id_token or the claims could not be decoded. */
    @Nullable
    IdTokenData idTokenData;

    /**
     * Parses a token response from the given JsonNode.
     *
     * @param node the JSON from the token endpoint; may be null
     * @return TokenData instance, or null if node is null or missing access_token
     */
    @Nullable
    public static TokenData fromJson(@Nullable JsonNode node) {
        if (node == null || node.isNull() || !node.has("access_token")) {
            return null;
        }
        String idTokenRaw = JsonSupport.textOrNull(node, "id_token");
        Integer expiresIn = JsonSupport.intOrNull(node, "expires_in");
        Instant expiresAt = expiresIn != null ? Instant.now().plusSeconds(expiresIn.longValue()) : null;
        IdTokenData claims = null;
        if (idTokenRaw != null) {
            try {
                claims = IdTokenData.fromJwt(idTokenRaw);
            } catch (InvalidIdTokenException ignored) {
                // decoding is best-effort here; the client validates explicitly when enabled
            }
        }
        return new TokenData(
                node.get("access_token").asText(),
                JsonSupport.textOrNull(node, "refresh_token"),
                idTokenRaw,
                expiresIn,
                JsonSupport.intOrNull(node, "refresh_expires_in"),
                JsonSupport.textOrNull(node, "token_type"),
                JsonSupport.textOrNull(node, "scope"),
                JsonSupport.textOrNull(node, "session_state"),
                expiresAt,
                claims);
    }

    /** True when the estimated access token expiration has passed. */
    public boolean expired() {
        return expiresAt != null && !expiresAt.isAfter(Instant.now());
    }

    /** Remaining estimated lifetime of the access token in seconds; null when unknown. */
    @Nullable
    public Long timeLeftSeconds() {
        if (expiresAt == null) {
            return null;
        }
        long seconds = java.time.Duration.between(Instant.now(), expiresAt).getSeconds();
        return Math.max(0L, seconds);
    }
}
