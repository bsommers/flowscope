import java.io.IOException;

public class vuln_variant_1 {
    public void pingHost(String host) throws IOException {
        // GOLD: CWE-078
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
