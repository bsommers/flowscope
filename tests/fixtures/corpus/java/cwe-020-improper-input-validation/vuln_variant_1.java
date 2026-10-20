public class vuln_variant_1 {
    public byte[] allocateBuffer(int requestedSize) {
        // GOLD: CWE-020
        return new byte[requestedSize];
    }
}
