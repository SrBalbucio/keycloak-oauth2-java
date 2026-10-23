package balbucio.keycloakoauth;

import lombok.Getter;
import org.jetbrains.annotations.Nullable;

import java.awt.Desktop;
import java.net.URI;

/**
 * Session resulting from a successful login.
 *
 * <p>Tokens are never persisted by the library — keep them wherever fits the
 * application (on desktop, the OS secure storage).
 */
@Getter
public final class Session {

    private final KeycloakClient client;
    private TokenData tokens;
    @Nullable
    private IdTokenData claims;

    Session(KeycloakClient client, TokenData tokens, @Nullable IdTokenData claims) {
        this.client = client;
        this.tokens = tokens;
        this.claims = claims;
    }

    /** Renews the tokens via {@code refresh_token}, updating tokens and claims in place. */
    public void refresh() throws KeycloakException {
        TokenData renewed = client.refreshTokens(tokens);
        this.tokens = renewed;
        this.claims = renewed.getIdTokenData();
    }

    /** True when the access token has already expired. */
    public boolean expired() {
        return tokens.expired();
    }

    /** Estimated remaining lifetime of the access token in seconds; null when unknown. */
    @Nullable
    public Long timeLeftSeconds() {
        return tokens.timeLeftSeconds();
    }

    /**
     * Ends the SSO session by opening the {@code end_session_endpoint} in the browser,
     * with {@code id_token_hint} and an optional {@code post_logout_redirect_uri}.
     *
     * @param postLogoutRedirectUri optional redirect after logout; may be null
     * @throws BrowserException if the browser could not be opened
     */
    public void logout(@Nullable String postLogoutRedirectUri) throws BrowserException {
        String url = client.endSessionUrl(tokens.getIdToken(), postLogoutRedirectUri);
        openBrowserStrict(url);
    }

    static void openBrowserStrict(String url) throws BrowserException {
        try {
            URI uri = new URI(url);
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(uri);
                return;
            }
            throw new BrowserException("Desktop não suporta abrir o navegador");
        } catch (BrowserException e) {
            throw e;
        } catch (Exception e) {
            throw new BrowserException(e.getMessage(), e);
        }
    }

    static void openBrowserLenient(String url) {
        try {
            openBrowserStrict(url);
        } catch (BrowserException e) {
            System.err.println("Não foi possível abrir o navegador (" + e.getMessage()
                    + "). Abra manualmente:\n" + url);
        }
    }

}
