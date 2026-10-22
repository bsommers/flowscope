import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;

public class vuln_variant_2 {
    public FileInputStream readUserFile(String baseDir, String userFilename) throws IOException {
        File file = resolvePath(baseDir, userFilename);
        return new FileInputStream(file);
    }

    private File resolvePath(String baseDir, String userFilename) {
        // GOLD: CWE-022
        return new File(baseDir, userFilename);
    }
}
