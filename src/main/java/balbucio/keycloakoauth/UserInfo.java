package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import lombok.Value;
import org.jetbrains.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * User profile returned by the {@code userinfo} endpoint.
 * Known fields are typed; everything else is preserved in {@link #getExtra() extra}.
 */
@Value
public class UserInfo {

    /** User identifier in the realm (immutable). */
    String sub;

    @Nullable
    String preferredUsername;

    @Nullable
    String name;

    @Nullable
    String givenName;

    @Nullable
    String familyName;

    @Nullable
    String email;

    @Nullable
    Boolean emailVerified;

    @Nullable
    RealmAccess realmAccess;

    /** Unknown fields preserved as parsed JSON (never null; may be empty). */
    ObjectNode extra;

    /** Parses a userinfo JSON document. */
    public static UserInfo fromJson(JsonNode node) throws KeycloakException {
        String sub = JsonSupport.textOrNull(node, "sub");
        if (sub == null) {
            throw new KeycloakException("resposta de token inválida: userinfo sem 'sub'");
        }
        ObjectNode extra = JsonSupport.MAPPER.createObjectNode();
        List<String> known = new ArrayList<>();
        Collections.addAll(known, "sub", "preferred_username", "name", "given_name",
                "family_name", "email", "email_verified", "realm_access");
        java.util.Iterator<java.util.Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            java.util.Map.Entry<String, JsonNode> field = fields.next();
            if (!known.contains(field.getKey())) {
                extra.set(field.getKey(), field.getValue());
            }
        }
        return new UserInfo(sub,
                JsonSupport.textOrNull(node, "preferred_username"),
                JsonSupport.textOrNull(node, "name"),
                JsonSupport.textOrNull(node, "given_name"),
                JsonSupport.textOrNull(node, "family_name"),
                JsonSupport.textOrNull(node, "email"),
                JsonSupport.booleanOrNull(node, "email_verified"),
                RealmAccess.fromJson(node.get("realm_access")),
                extra);
    }
}
