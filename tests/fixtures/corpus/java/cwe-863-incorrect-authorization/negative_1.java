import java.util.Map;

public class negative_1 {
    static class Document {
        String ownerId;
        String content;
        Document(String ownerId, String content) {
            this.ownerId = ownerId;
            this.content = content;
        }
    }

    public String getDocument(Map<String, Document> documentsById, String requestingUser, String documentId) {
        Document doc = documentsById.get(documentId);
        if (doc == null) {
            throw new RuntimeException("not found");
        }
        if (!doc.ownerId.equals(requestingUser)) {
            throw new SecurityException("requesting user does not own this document");
        }
        return doc.content;
    }
}
