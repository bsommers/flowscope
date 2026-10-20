import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

public class vuln_variant_1 {
    public void createSecretFile(Path path) throws IOException {
        Files.createFile(path);
        // GOLD: CWE-276
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxrwxrwx"));
    }
}
