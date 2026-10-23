package balbucio.keycloakoauth;

import lombok.Getter;

/**
 * A login started by {@link KeycloakClient#beginLogin()}: callback server already
 * listening, {@code state}/{@code nonce}/PKCE generated, authorization URL ready
 * to open in the browser.
 */
@Getter
public final class LoginFlow {

    /** Authorization URL to open in the user's browser. */
    private final String url;

    /** Effective {@code redirect_uri} (reflects the real port, including ephemeral ones). */
    private final String redirectUri;

    final String state;

    LoginFlow(String url, String redirectUri, String state) {
        this.url = url;
        this.redirectUri = redirectUri;
        this.state = state;
    }
}
