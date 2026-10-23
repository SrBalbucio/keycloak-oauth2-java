package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import lombok.Value;
import org.jetbrains.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;

/**
 * Parsed claims from the OpenID Connect ID token (JWT payload).
 * Known claims are typed; unknown claims are preserved in {@link #getExtra() extra}.
 *
 * <p>Claims can be checked against the current login with
 * {@link #validate(String, String, String, long)} ({@code iss}/{@code aud}/{@code exp}/{@code nonce}/{@code azp}).
 * The signature is not verified: on the code exchange the token comes straight from the
 * token endpoint over TLS, where signature verification is not required
 * (OIDC Core §3.1.3.7).
 */
@Value
public class IdTokenData {

    /** Subject – unique identifier for the user (required). */
    String sub;

    /** Issuer – who issued the token (required). */
    String iss;

    /** Audiences – intended recipient(s), often the client_id (required). */
    List<String> aud;

    /** Expiration time – Unix timestamp in seconds (required in OIDC). */
    @Nullable
    Long exp;

    /** Issued at – Unix timestamp in seconds (optional). */
    @Nullable
    Long iat;

    /** Authentication time – when the user authenticated (optional). */
    @Nullable
    Long authTime;

    /** Nonce – if sent in the authorization request (optional). */
    @Nullable
    String nonce;

    /** Authorized party – required check when there are multiple audiences (optional). */
    @Nullable
    String azp;

    /** Keycloak session state (optional, opaque). */
    @Nullable
    String sessionState;

    /** Preferred username (optional, common in Keycloak). */
    @Nullable
    String preferredUsername;

    /** Full name (optional). */
    @Nullable
    String name;

    /** Email address (optional). */
    @Nullable
    String email;

    /** Whether the email was verified (optional). */
    @Nullable
    Boolean emailVerified;

    /** Given name (optional). */
    @Nullable
    String givenName;

    /** Family name (optional). */
    @Nullable
    String familyName;

    /** Realm roles ({@code realm_access.roles}), when present. */
    @Nullable
    RealmAccess realmAccess;

    /** Unknown claims preserved as parsed JSON (never null; may be empty). */
    ObjectNode extra;

    private static final List<String> KNOWN_CLAIMS = knownClaims();

    private static List<String> knownClaims() {
        List<String> known = new ArrayList<>();
        Collections.addAll(known, "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce",
                "azp", "session_state", "preferred_username", "name", "email", "email_verified",
                "given_name", "family_name", "realm_access");
        return Collections.unmodifiableList(known);
    }

    /**
     * First audience, for compatibility with the pre-2.0 single-string {@code aud}.
     * Prefer {@link #getAud()} when the token may carry multiple audiences.
     */
    @Nullable
    public String getFirstAudience() {
        return aud == null || aud.isEmpty() ? null : aud.get(0);
    }

    /**
     * Decodes the payload of an ID token JWT <b>without verifying the signature</b>.
     * Only decodes the payload; does not verify the signature.
     *
     * @param idToken the raw ID token JWT string; may be null or invalid
     * @return IdTokenData with the claims
     * @throws InvalidIdTokenException if the token is null, malformed, or misses required claims
     */
    public static IdTokenData fromJwt(@Nullable String idToken) throws InvalidIdTokenException {
        if (idToken == null || idToken.isEmpty()) {
            throw new InvalidIdTokenException("JWT ausente");
        }
        String[] parts = idToken.split("\\.");
        if (parts.length != 3) {
            throw new InvalidIdTokenException("JWT precisa de 3 segmentos, recebidos " + parts.length);
        }
        final JsonNode node;
        try {
            String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            node = JsonSupport.MAPPER.readTree(payloadJson);
        } catch (IllegalArgumentException e) {
            throw new InvalidIdTokenException("payload em base64url inválido: " + e.getMessage(), e);
        } catch (java.io.IOException e) {
            throw new InvalidIdTokenException("claims inválidas: " + e.getMessage(), e);
        }
        if (node == null || !node.isObject()) {
            throw new InvalidIdTokenException("claims inválidas: payload não é um objeto JSON");
        }
        String sub = JsonSupport.textOrNull(node, "sub");
        String iss = JsonSupport.textOrNull(node, "iss");
        Long exp = JsonSupport.longOrNull(node, "exp");
        if (sub == null || iss == null || exp == null) {
            throw new InvalidIdTokenException("claims obrigatórias ausentes (sub, iss, exp)");
        }

        ObjectNode extra = JsonSupport.MAPPER.createObjectNode();
        java.util.Iterator<java.util.Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            java.util.Map.Entry<String, JsonNode> field = fields.next();
            if (!KNOWN_CLAIMS.contains(field.getKey())) {
                extra.set(field.getKey(), field.getValue());
            }
        }

        return new IdTokenData(
                sub,
                iss,
                Collections.unmodifiableList(audiences(node)),
                exp,
                JsonSupport.longOrNull(node, "iat"),
                JsonSupport.longOrNull(node, "auth_time"),
                JsonSupport.textOrNull(node, "nonce"),
                JsonSupport.textOrNull(node, "azp"),
                JsonSupport.textOrNull(node, "session_state"),
                JsonSupport.textOrNull(node, "preferred_username"),
                JsonSupport.textOrNull(node, "name"),
                JsonSupport.textOrNull(node, "email"),
                JsonSupport.booleanOrNull(node, "email_verified"),
                JsonSupport.textOrNull(node, "given_name"),
                JsonSupport.textOrNull(node, "family_name"),
                RealmAccess.fromJson(node.get("realm_access")),
                extra);
    }

    /**
     * Validates the claims against the current login: {@code iss}, {@code aud}
     * (with {@code azp} for multiple audiences), {@code exp} (with clock leeway)
     * and {@code nonce}.
     *
     * @param issuer      expected issuer (effective endpoints issuer)
     * @param audience    expected audience (the client_id)
     * @param nonce       expected nonce of the current login; null skips the check
     * @param leewaySecs  clock tolerance in seconds applied to {@code exp}
     * @throws InvalidIdTokenException if any check fails
     */
    public void validate(String issuer, String audience, @Nullable String nonce, long leewaySecs)
            throws InvalidIdTokenException {
        if (!issuer.equals(iss)) {
            throw new InvalidIdTokenException("issuer divergente: esperado '" + issuer + "', recebido '" + iss + "'");
        }
        if (aud == null || !aud.contains(audience)) {
            throw new InvalidIdTokenException("audience '" + audience + "' ausente em " + aud);
        }
        if (aud.size() > 1 && azp != null && !azp.equals(audience)) {
            throw new InvalidIdTokenException("azp '" + azp + "' difere do client '" + audience + "'");
        }
        if (exp == null) {
            throw new InvalidIdTokenException("claims obrigatórias ausentes (exp)");
        }
        long now = System.currentTimeMillis() / 1000L;
        if (now > exp + leewaySecs) {
            throw new InvalidIdTokenException("token expirado");
        }
        if (nonce != null && !nonce.equals(this.nonce)) {
            throw new InvalidIdTokenException("nonce não corresponde ao login iniciado");
        }
    }

    private static List<String> audiences(JsonNode node) {
        List<String> result = new ArrayList<>();
        JsonNode audNode = node.get("aud");
        if (audNode == null || audNode.isNull() || audNode.isMissingNode()) {
            return result;
        }
        if (audNode.isArray()) {
            for (JsonNode entry : audNode) {
                result.add(entry.asText());
            }
        } else {
            result.add(audNode.asText());
        }
        return result;
    }
}
