import java.util.Map;

public class vuln_variant_2 {
    public int getUsernameLength(Map<String, String> usersById, String userId) {
        String username = usersById.get(userId);
        return lengthOf(username);
    }

    private int lengthOf(String username) {
        // GOLD: CWE-476
        return username.length();
    }
}
