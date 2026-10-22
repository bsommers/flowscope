import java.util.Map;

public class vuln_variant_1 {
    public int getUsernameLength(Map<String, String> usersById, String userId) {
        String username = usersById.get(userId);
        // GOLD: CWE-476
        return username.length();
    }
}
