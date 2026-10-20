import java.util.Map;

public class vuln_variant_1 {
    public String getDocument(Map<String, String> documentsById, String requestingUser, String documentId) {
        // GOLD: CWE-863
        if (!documentsById.containsKey(documentId)) {
            throw new RuntimeException("not found");
        }
        return documentsById.get(documentId);
    }
}
