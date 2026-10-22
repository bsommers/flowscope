import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

public class vuln_variant_2 {
    public void createSecretFile(Path path) throws IOException {
        Files.createFile(path);
        applyPermissions(path);
    }

    private void applyPermissions(Path path) throws IOException {
        // GOLD: CWE-276
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxrwxrwx"));
    }
}
