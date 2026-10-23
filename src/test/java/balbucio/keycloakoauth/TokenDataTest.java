package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Paridade com tokens.rs (mais campos Java: refresh_expires_in). */
class TokenDataTest {

    private static final String BODY = "{"
            + "\"access_token\":\"at-1\","
            + "\"refresh_token\":\"rt-1\","
            + "\"id_token\":\"id-1\","
            + "\"token_type\":\"Bearer\","
            + "\"expires_in\":300,"
            + "\"refresh_expires_in\":1800,"
            + "\"scope\":\"openid profile\","
            + "\"session_state\":\"ss-1\""
            + "}";

    @Test
    void parseCompletoCalculaExpiracao() throws Exception {
        JsonNode node = JsonSupport.MAPPER.readTree(BODY);
        TokenData set = TokenData.fromJson(node);
        assertNotNull(set);
        assertEquals("at-1", set.getAccessToken());
        assertEquals("rt-1", set.getRefreshToken());
        assertEquals("Bearer", set.getTokenType());
        assertEquals(Integer.valueOf(1800), set.getRefreshExpiresIn());
        assertEquals("ss-1", set.getSessionState());
        assertNotNull(set.getExpiresAt());
        Long left = set.timeLeftSeconds();
        assertNotNull(left);
        assertTrue(left <= 300 && left > 290);
        assertFalse(set.expired());
    }

    @Test
    void semAccessTokenRetornaNull() throws Exception {
        JsonNode node = JsonSupport.MAPPER.readTree("{\"error\":\"invalid_grant\"}");
        assertNull(TokenData.fromJson(node));
    }
}
