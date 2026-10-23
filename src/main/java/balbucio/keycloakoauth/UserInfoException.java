package balbucio.keycloakoauth;

import lombok.Getter;

/** The userinfo endpoint answered with an error status. */
@Getter
public class UserInfoException extends KeycloakException {

    private final int status;
    private final String body;

    public UserInfoException(int status, String body) {
        super("userinfo respondeu " + status + ": " + body);
        this.status = status;
        this.body = body;
    }
}
