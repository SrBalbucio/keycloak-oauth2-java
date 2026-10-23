package balbucio.keycloakoauth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Paridade com config.rs. */
class KeycloakAuthConfigTest {

    @Test
    void defaultsSaoEstaveis() {
        KeycloakAuthConfig config = KeycloakAuthConfig.builder().clientId("app").build();
        assertEquals("http://localhost:8080", config.getBaseUrl());
        assertEquals("master", config.getRealm());
        assertEquals(8765, config.getRedirectPort());
        assertEquals("/callback", config.getRedirectPath());
        assertEquals("openid", config.getScope());
        assertTrue(config.isUseDiscovery());
        assertTrue(config.isValidateIdToken());
    }

    @Test
    void issuerERedirectUriDerivados() {
        KeycloakAuthConfig config = KeycloakAuthConfig.builder()
                .baseUrl("https://auth.test/")
                .realm("hyper")
                .clientId("app")
                .build();
        assertEquals("https://auth.test/realms/hyper", config.getIssuer());
        assertEquals("http://localhost:8765/callback", config.getRedirectUri());
    }

    @Test
    void validacoesDeCampo() {
        IllegalArgumentException err = assertThrows(IllegalArgumentException.class, () ->
                KeycloakAuthConfig.builder().clientId("x").baseUrl("ftp://x").build());
        assertTrue(err.getMessage().contains("http"));

        err = assertThrows(IllegalArgumentException.class, () ->
                KeycloakAuthConfig.builder().build());
        assertTrue(err.getMessage().contains("client_id"));

        err = assertThrows(IllegalArgumentException.class, () ->
                KeycloakAuthConfig.builder().clientId("x").redirectPath("callback").build());
        assertTrue(err.getMessage().contains("redirect_path"));
    }
}
