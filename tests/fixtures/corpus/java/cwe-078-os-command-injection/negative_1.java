import java.io.IOException;

public class negative_1 {
    public void pingHost(String host) throws IOException {
        new ProcessBuilder("ping", "-c", "1", host).start();
    }
}
