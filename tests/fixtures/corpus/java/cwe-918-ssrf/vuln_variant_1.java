import java.io.IOException;
import java.io.InputStream;
import java.net.URI;

public class vuln_variant_1 {
    public InputStream fetchPreviewImage(String userSuppliedUrl) throws IOException {
        // GOLD: CWE-918
        return URI.create(userSuppliedUrl).toURL().openStream();
    }
}
