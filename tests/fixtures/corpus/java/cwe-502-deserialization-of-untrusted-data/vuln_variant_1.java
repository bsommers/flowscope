import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;

public class vuln_variant_1 {
    public Object deserializeSession(byte[] untrustedBytes) throws IOException, ClassNotFoundException {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(untrustedBytes));
        // GOLD: CWE-502
        return ois.readObject();
    }
}
