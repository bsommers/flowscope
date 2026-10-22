import java.io.FileOutputStream;
import java.io.IOException;

public class vuln_variant_1 {
    public void saveUpload(String uploadDir, String filename, byte[] content) throws IOException {
        // GOLD: CWE-434
        try (FileOutputStream out = new FileOutputStream(uploadDir + "/" + filename)) {
            out.write(content);
        }
    }
}
