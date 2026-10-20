import java.security.MessageDigest;
import java.util.Map;

public class negative_1 {
    public boolean authenticate(Map<String, byte[]> storedPasswordHashes, String username,
            byte[] suppliedPasswordHash) throws Exception {
        byte[] stored = storedPasswordHashes.get(username);
        if (stored == null) {
            return false;
        }
        return MessageDigest.isEqual(stored, suppliedPasswordHash);
    }
}
