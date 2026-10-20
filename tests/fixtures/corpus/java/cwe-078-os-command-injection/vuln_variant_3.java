import java.io.IOException;

public class vuln_variant_3 {
    public void pingHost(String host) throws IOException {
        // GOLD: CWE-078
        new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
    }
}
