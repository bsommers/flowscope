import java.util.Map;

public class vuln_variant_2 {
    public String getDocument(Map<String, String> documentsById, String requestingUser, String documentId) {
        checkAccess(documentsById, documentId);
        return documentsById.get(documentId);
    }

    private void checkAccess(Map<String, String> documentsById, String documentId) {
        // GOLD: CWE-863
        if (!documentsById.containsKey(documentId)) {
            throw new RuntimeException("not found");
        }
    }
}
