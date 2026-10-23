package balbucio.keycloakoauth;

/**
 * Base checked exception for all Keycloak OAuth2/OIDC operations.
 * Mirrors the typed {@code KeycloakError} enum of the Rust sibling library.
 */
public class KeycloakException extends Exception {

    public KeycloakException(String message) {
        super(message);
    }

    public KeycloakException(String message, Throwable cause) {
        super(message, cause);
    }
}
