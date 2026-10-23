package balbucio.keycloakoauth;

/** The browser could not be opened for login/logout. */
public class BrowserException extends KeycloakException {

    public BrowserException(String message) {
        super("falha ao abrir o navegador: " + message);
    }

    public BrowserException(String message, Throwable cause) {
        super("falha ao abrir o navegador: " + message, cause);
    }
}
