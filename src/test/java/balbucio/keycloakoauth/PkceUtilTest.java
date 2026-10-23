package balbucio.keycloakoauth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Vetores do RFC 7636 — não alterar (paridade com pkce.rs). */
class PkceUtilTest {

    @Test
    void vetorDoRfc7636() {
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                PkceUtil.generateCodeChallenge(verifier));
    }

    @Test
    void verifierGeradoTem43CaracteresUrlSafe() {
        String verifier = PkceUtil.generateCodeVerifier();
        assertEquals(43, verifier.length());
        for (char c : verifier.toCharArray()) {
            assertTrue(Character.isLetterOrDigit(c) || c == '-' || c == '_',
                    "caractere inesperado: " + c);
        }
    }
}
