import java.io.IOException;

public class vuln_variant_2 {
    public void pingHost(String host) throws IOException {
        String command = buildPingCommand(host);
        Runtime.getRuntime().exec(command);
    }

    private String buildPingCommand(String host) {
        // GOLD: CWE-078
        return "ping -c 1 " + host;
    }
}
