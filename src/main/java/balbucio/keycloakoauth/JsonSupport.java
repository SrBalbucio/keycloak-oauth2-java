package balbucio.keycloakoauth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jetbrains.annotations.Nullable;

/** Shared Jackson helpers (single {@link ObjectMapper}, tolerant field readers). */
final class JsonSupport {

    static final ObjectMapper MAPPER = new ObjectMapper();

    private JsonSupport() {
    }

    @Nullable
    static String textOrNull(@Nullable JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        JsonNode value = node.get(field);
        return value == null || value.isNull() || value.isMissingNode() ? null : value.asText();
    }

    @Nullable
    static Long longOrNull(@Nullable JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull() || value.isMissingNode()) {
            return null;
        }
        return value.isNumber() ? value.longValue() : null;
    }

    @Nullable
    static Integer intOrNull(@Nullable JsonNode node, String field) {
        Long value = longOrNull(node, field);
        return value == null ? null : value.intValue();
    }

    @Nullable
    static Boolean booleanOrNull(@Nullable JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull() || value.isMissingNode() || !value.isBoolean()) {
            return null;
        }
        return value.booleanValue();
    }
}
