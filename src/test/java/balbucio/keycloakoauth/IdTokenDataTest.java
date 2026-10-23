package balbucio.keycloakoauth;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Paridade com id_token.rs. */
class IdTokenDataTest {

    private static final String ISSUER = "https://auth.test/realms/hyper";

    private static String b64(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String jwt(String claimsJson) {
        return b64("{\"alg\":\"RS256\",\"typ\":\"JWT\"}") + "." + b64(claimsJson) + ".sig";
    }

    private static String claims(String overridesJson) {
        // base: iss/aud/sub/exp/nonce; overrides substituem ou adicionam campos via merge simples
        String base = "\"iss\":\"https://auth.test/realms/hyper\",\"aud\":\"app\",\"sub\":\"user-1\","
                + "\"exp\":4102444800,\"nonce\":\"n-1\"";
        return merge(base, overridesJson);
    }

    private static String merge(String base, String overrides) {
        if (overrides == null || overrides.trim().isEmpty() || "{}".equals(overrides.trim())) {
            return "{" + base + "}";
        }
        String inner = overrides.trim();
        inner = inner.substring(1, inner.length() - 1).trim();
        // overrides vencem: coloca os pares do override depois (Jackson: último valor vence)
        return "{" + base + "," + inner + "}";
    }

    @Test
    void decodificaEValidaFluxoFeliz() throws Exception {
        IdTokenData parsed = IdTokenData.fromJwt(jwt(claims("{}")));
        parsed.validate(ISSUER, "app", "n-1", 30);
        assertEquals("user-1", parsed.getSub());
        assertEquals(Arrays.asList("app"), parsed.getAud());
    }

    @Test
    void audComoArrayEAzpDivergenteFalham() throws Exception {
        IdTokenData parsed = IdTokenData.fromJwt(jwt(claims("{\"aud\":[\"app\",\"other\"],\"azp\":\"other\"}")));
        assertEquals(Arrays.asList("app", "other"), parsed.getAud());
        InvalidIdTokenException err = assertThrows(InvalidIdTokenException.class,
                () -> parsed.validate(ISSUER, "app", null, 30));
        assertTrue(err.getMessage().contains("azp"));

        IdTokenData other = IdTokenData.fromJwt(jwt(claims("{\"aud\":[\"other\"]}")));
        assertThrows(InvalidIdTokenException.class, () -> other.validate(ISSUER, "app", null, 30));
    }

    @Test
    void issuerENonceDivergentesFalham() throws Exception {
        IdTokenData evil = IdTokenData.fromJwt(jwt(claims("{\"iss\":\"https://evil.test/realms/hyper\"}")));
        assertThrows(InvalidIdTokenException.class, () -> evil.validate(ISSUER, "app", null, 30));

        IdTokenData wrongNonce = IdTokenData.fromJwt(jwt(claims("{\"nonce\":\"n-2\"}")));
        InvalidIdTokenException err = assertThrows(InvalidIdTokenException.class,
                () -> wrongNonce.validate(ISSUER, "app", "n-1", 30));
        assertTrue(err.getMessage().contains("nonce"));

        IdTokenData ok = IdTokenData.fromJwt(jwt(claims("{}")));
        ok.validate(ISSUER, "app", null, (long) (Integer.MAX_VALUE));
    }

    @Test
    void expiradoFalhaELeewayAjuda() throws Exception {
        IdTokenData parsed = IdTokenData.fromJwt(jwt(claims("{\"exp\":1000000}")));
        assertThrows(InvalidIdTokenException.class, () -> parsed.validate(ISSUER, "app", null, 30));
        parsed.validate(ISSUER, "app", null, Long.MAX_VALUE / 2);
    }

    @Test
    void jwtMalformadoEErro() {
        assertThrows(InvalidIdTokenException.class, () -> IdTokenData.fromJwt("so-um-ponto"));
        assertThrows(InvalidIdTokenException.class, () -> IdTokenData.fromJwt("a.!!!.c"));
    }

    @Test
    void claimsExtrasERealmAccessSaoPreservados() throws Exception {
        IdTokenData parsed = IdTokenData.fromJwt(jwt(claims(
                "{\"custom\":\"valor\",\"realm_access\":{\"roles\":[\"admin\",\"dev\"]}}")));
        assertEquals("valor", parsed.getExtra().get("custom").asText());
        assertEquals(Arrays.asList("admin", "dev"), parsed.getRealmAccess().getRoles());
    }
}
