import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;

public class vuln_variant_1 {
    public FileInputStream readUserFile(String baseDir, String userFilename) throws IOException {
        // GOLD: CWE-022
        File file = new File(baseDir + "/" + userFilename);
        return new FileInputStream(file);
    }
}
