package balbucio.keycloakoauth;

/** The {@code state} is unknown, already used, or belongs to another login flow. */
public class InvalidStateException extends KeycloakException {

    public InvalidStateException() {
        super("state inválido: desconhecido, já utilizado ou de outro fluxo");
    }
}
