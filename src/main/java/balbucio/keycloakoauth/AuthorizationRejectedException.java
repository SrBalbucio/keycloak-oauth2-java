package balbucio.keycloakoauth;

import lombok.Getter;

/**
 * The authorization server returned an {@code error} on the login callback.
 */
@Getter
public class AuthorizationRejectedException extends KeycloakException {

    private final String error;
    private final String description;

    public AuthorizationRejectedException(String error, String description) {
        super("login rejeitado pelo servidor de autorização: " + error + ": " + description);
        this.error = error;
        this.description = description;
    }
}
