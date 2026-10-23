package balbucio.keycloakoauth;

import lombok.Getter;

/** No one completed the login within the configured callback timeout. */
@Getter
public class CallbackTimeoutException extends KeycloakException {

    private final long timeoutSeconds;

    public CallbackTimeoutException(long timeoutSeconds) {
        super("timeout aguardando o callback de login (" + timeoutSeconds + "s)");
        this.timeoutSeconds = timeoutSeconds;
    }
}
