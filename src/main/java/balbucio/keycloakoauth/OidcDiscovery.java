package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import lombok.Value;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.jetbrains.annotations.Nullable;

import java.io.IOException;

/**
 * The realm's {@code .well-known/openid-configuration} document (fields used by this library).
 * Fetch/parsing counterpart of {@code discovery.rs} in the Rust sibling library.
 */
@Value
public class OidcDiscovery {

    String issuer;
    String authorizationEndpoint;
    String tokenEndpoint;
    @Nullable
    String userinfoEndpoint;
    @Nullable
    String endSessionEndpoint;
    @Nullable
    String jwksUri;

    /**
     * Fetches and parses the discovery document of the given issuer.
     *
     * @throws DiscoveryException if the HTTP call fails or the document is invalid
     */
    public static OidcDiscovery fetch(OkHttpClient http, String issuer) throws DiscoveryException {
        String url = Endpoints.stripTrailingSlash(issuer) + "/.well-known/openid-configuration";
        Request request = new Request.Builder()
                .url(url)
                .header("Accept", "application/json")
                .get()
                .build();
        final String body;
        final int status;
        try (Response response = http.newCall(request).execute()) {
            status = response.code();
            ResponseBody responseBody = response.body();
            body = responseBody != null ? responseBody.string() : "";
        } catch (IOException e) {
            throw new DiscoveryException("erro de rede em " + url + ": " + e.getMessage(), e);
        }
        if (status < 200 || status >= 300) {
            throw new DiscoveryException("HTTP " + status + " em " + url);
        }
        try {
            JsonNode node = JsonSupport.MAPPER.readTree(body);
            String discoveredIssuer = requiredText(node, "issuer");
            String authorization = requiredText(node, "authorization_endpoint");
            String token = requiredText(node, "token_endpoint");
            return new OidcDiscovery(discoveredIssuer, authorization, token,
                    JsonSupport.textOrNull(node, "userinfo_endpoint"),
                    JsonSupport.textOrNull(node, "end_session_endpoint"),
                    JsonSupport.textOrNull(node, "jwks_uri"));
        } catch (DiscoveryException e) {
            throw e;
        } catch (Exception e) {
            throw new DiscoveryException("JSON inválido de " + url + ": " + e.getMessage(), e);
        }
    }

    private static String requiredText(JsonNode node, String field) throws DiscoveryException {
        String value = JsonSupport.textOrNull(node, field);
        if (value == null) {
            throw new DiscoveryException("documento de descoberta sem o campo '" + field + "'");
        }
        return value;
    }
}
