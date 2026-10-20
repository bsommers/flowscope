import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Set;

public class negative_1 {
    private static final Set<String> ALLOWED_EXTENSIONS = Set.of(".png", ".jpg", ".jpeg", ".pdf");

    public void saveUpload(String uploadDir, String filename, byte[] content) throws IOException {
        String lower = filename.toLowerCase();
        boolean allowed = ALLOWED_EXTENSIONS.stream().anyMatch(lower::endsWith);
        if (!allowed) {
            throw new SecurityException("file type not allowed");
        }
        try (FileOutputStream out = new FileOutputStream(uploadDir + "/" + filename)) {
            out.write(content);
        }
    }
}
