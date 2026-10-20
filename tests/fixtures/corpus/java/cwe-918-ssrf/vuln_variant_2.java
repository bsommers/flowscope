import java.io.IOException;
import java.io.InputStream;
import java.net.URI;

public class vuln_variant_2 {
    public InputStream fetchPreviewImage(String userSuppliedUrl) throws IOException {
        return openConnection(userSuppliedUrl);
    }

    private InputStream openConnection(String url) throws IOException {
        // GOLD: CWE-918
        return URI.create(url).toURL().openStream();
    }
}
