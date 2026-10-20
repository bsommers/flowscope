import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;

public class negative_1 {
    public FileInputStream readUserFile(String baseDir, String userFilename) throws IOException {
        File base = new File(baseDir).getCanonicalFile();
        File file = new File(base, userFilename).getCanonicalFile();
        if (!file.getPath().startsWith(base.getPath() + File.separator)) {
            throw new SecurityException("path traversal attempt blocked");
        }
        return new FileInputStream(file);
    }
}
