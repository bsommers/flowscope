public class vuln_variant_2 {
    public byte[] allocateBuffer(int requestedSize) {
        return newBuffer(requestedSize);
    }

    private byte[] newBuffer(int size) {
        // GOLD: CWE-020
        return new byte[size];
    }
}
