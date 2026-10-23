package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import lombok.Value;
import org.jetbrains.annotations.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Realm roles in Keycloak ({@code realm_access.roles}). */
@Value
public class RealmAccess {

    List<String> roles;

    @Nullable
    static RealmAccess fromJson(@Nullable JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return null;
        }
        JsonNode rolesNode = node.get("roles");
        List<String> roles = new ArrayList<>();
        if (rolesNode != null && rolesNode.isArray()) {
            for (JsonNode role : rolesNode) {
                roles.add(role.asText());
            }
        }
        return new RealmAccess(Collections.unmodifiableList(roles));
    }
}
