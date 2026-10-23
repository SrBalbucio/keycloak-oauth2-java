package balbucio.keycloakoauth;

/** The login flow exceeded its TTL and must be restarted. */
public class LoginExpiredException extends KeycloakException {

    public LoginExpiredException() {
        super("fluxo de login expirado; inicie um novo login");
    }
}
