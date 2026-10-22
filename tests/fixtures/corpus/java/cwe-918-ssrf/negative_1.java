import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.Set;

public class negative_1 {
    private static final Set<String> ALLOWED_HOSTS = Set.of("images.example.com", "cdn.example.com");

    public InputStream fetchPreviewImage(String userSuppliedUrl) throws IOException {
        URI uri = URI.create(userSuppliedUrl);
        if (!ALLOWED_HOSTS.contains(uri.getHost())) {
            throw new SecurityException("host not in allowlist: " + uri.getHost());
        }
        return uri.toURL().openStream();
    }
}
