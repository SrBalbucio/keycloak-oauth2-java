package balbucio.keycloakoauth;

/** The ID token is malformed or its claims failed validation. */
public class InvalidIdTokenException extends KeycloakException {

    public InvalidIdTokenException(String message) {
        super("id token inválido: " + message);
    }

    public InvalidIdTokenException(String message, Throwable cause) {
        super("id token inválido: " + message, cause);
    }
}
