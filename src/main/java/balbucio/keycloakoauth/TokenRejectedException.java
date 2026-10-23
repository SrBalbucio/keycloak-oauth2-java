package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Getter;
import org.jetbrains.annotations.Nullable;

/**
 * The token endpoint rejected the request (e.g. {@code invalid_grant}).
 * Carries the HTTP status and the OAuth2 {@code error}/{@code error_description} fields.
 */
@Getter
public class TokenRejectedException extends KeycloakException {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final int status;
    private final String error;
    @Nullable
    private final String errorDescription;

    public TokenRejectedException(int status, String error, @Nullable String errorDescription) {
        super("endpoint de token respondeu " + status + ": " + error
                + (errorDescription != null ? ": " + errorDescription : ""));
        this.status = status;
        this.error = error;
        this.errorDescription = errorDescription;
    }

    /**
     * Builds the exception from a token endpoint error response body, parsing the
     * OAuth2 error JSON when possible (mirrors {@code token_rejected} in Rust).
     */
    public static TokenRejectedException fromResponse(int status, @Nullable String body) {
        if (body != null) {
            try {
                JsonNode node = MAPPER.readTree(body);
                JsonNode error = node.get("error");
                if (error != null && !error.isNull()) {
                    JsonNode desc = node.get("error_description");
                    return new TokenRejectedException(status, error.asText(),
                            desc == null || desc.isNull() ? null : desc.asText());
                }
            } catch (Exception ignored) {
                // falls through to the unknown-error branch below
            }
            String truncated = body.length() > 200 ? body.substring(0, 200) : body;
            return new TokenRejectedException(status, "unknown", truncated);
        }
        return new TokenRejectedException(status, "unknown", null);
    }
}
