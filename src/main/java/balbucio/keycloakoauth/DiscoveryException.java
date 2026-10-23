package balbucio.keycloakoauth;

/** The OIDC discovery document could not be fetched or parsed. */
public class DiscoveryException extends KeycloakException {

    public DiscoveryException(String message) {
        super("descoberta OIDC falhou: " + message);
    }

    public DiscoveryException(String message, Throwable cause) {
        super("descoberta OIDC falhou: " + message, cause);
    }
}
