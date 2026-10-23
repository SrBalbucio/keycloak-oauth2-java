package balbucio.keycloakoauth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Paridade com endpoints.rs. */
class EndpointsTest {

    @Test
    void derivadosSeguemOFormatoKeycloak() {
        Endpoints ep = Endpoints.derived("https://auth.test/", "hyper");
        assertEquals("https://auth.test/realms/hyper", ep.getIssuer());
        assertEquals("https://auth.test/realms/hyper/protocol/openid-connect/auth", ep.getAuthorization());
        assertEquals("https://auth.test/realms/hyper/protocol/openid-connect/token", ep.getToken());
        assertEquals("https://auth.test/realms/hyper/protocol/openid-connect/userinfo", ep.getUserinfo());
        assertEquals("https://auth.test/realms/hyper/protocol/openid-connect/logout", ep.getEndSession());
        assertEquals("https://auth.test/realms/hyper/protocol/openid-connect/certs", ep.getJwks());
    }
}
