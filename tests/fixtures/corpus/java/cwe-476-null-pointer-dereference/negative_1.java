import java.util.Map;

public class negative_1 {
    public int getUsernameLength(Map<String, String> usersById, String userId) {
        String username = usersById.get(userId);
        if (username == null) {
            return 0;
        }
        return username.length();
    }
}
