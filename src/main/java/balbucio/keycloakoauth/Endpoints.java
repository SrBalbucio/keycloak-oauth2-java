package balbucio.keycloakoauth;

import lombok.Value;
import org.jetbrains.annotations.Nullable;

/**
 * Effective OIDC endpoints used by the client — from OIDC discovery
 * ({@code .well-known/openid-configuration}) or derived from
 * {@code baseUrl}/{@code realm} (fallback).
 */
@Value
public class Endpoints {

    /** Issuer of the realm (discovered or derived). */
    String issuer;

    /** Authorization endpoint. */
    String authorization;

    /** Token endpoint. */
    String token;

    /** Userinfo endpoint; may be null when the realm does not expose one. */
    @Nullable
    String userinfo;

    /** {@code end_session_endpoint} (RP-initiated logout); may be null. */
    @Nullable
    String endSession;

    /** {@code jwks_uri} (reserved for future signature verification); may be null. */
    @Nullable
    String jwks;

    /** Derives the endpoints in the standard Keycloak layout. */
    public static Endpoints derived(String baseUrl, String realm) {
        String issuer = stripTrailingSlash(baseUrl) + "/realms/" + realm;
        String base = issuer + "/protocol/openid-connect";
        return new Endpoints(issuer,
                base + "/auth",
                base + "/token",
                base + "/userinfo",
                base + "/logout",
                base + "/certs");
    }

    static Endpoints fromDiscovery(OidcDiscovery discovery) {
        return new Endpoints(discovery.getIssuer(),
                discovery.getAuthorizationEndpoint(),
                discovery.getTokenEndpoint(),
                discovery.getUserinfoEndpoint(),
                discovery.getEndSessionEndpoint(),
                discovery.getJwksUri());
    }

    static String stripTrailingSlash(String value) {
        return value == null ? null : value.replaceAll("/+$", "");
    }
}
