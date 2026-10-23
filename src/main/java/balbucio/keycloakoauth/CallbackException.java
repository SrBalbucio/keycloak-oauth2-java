package balbucio.keycloakoauth;

/** Failure of the loopback callback server (bind, I/O, or already closed). */
public class CallbackException extends KeycloakException {

    public CallbackException(String message) {
        super(message);
    }

    public CallbackException(String message, Throwable cause) {
        super(message, cause);
    }
}
