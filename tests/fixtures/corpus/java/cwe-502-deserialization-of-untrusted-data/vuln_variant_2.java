import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;

public class vuln_variant_2 {
    public Object deserializeSession(byte[] untrustedBytes) throws IOException, ClassNotFoundException {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(untrustedBytes));
        return readIt(ois);
    }

    private Object readIt(ObjectInputStream ois) throws IOException, ClassNotFoundException {
        // GOLD: CWE-502
        return ois.readObject();
    }
}
