import java.nio.charset.StandardCharsets;
import java.util.Map;

public class negative_1 {
    // Safe alternative: parse a restricted, self-defined key=value wire format instead of
    // Java native serialization.
    public Map<String, String> deserializeSession(byte[] untrustedBytes) {
        String text = new String(untrustedBytes, StandardCharsets.UTF_8);
        Map<String, String> result = new java.util.HashMap<>();
        for (String line : text.split("\n")) {
            String[] parts = line.split("=", 2);
            if (parts.length == 2) {
                result.put(parts[0], parts[1]);
            }
        }
        return result;
    }
}
