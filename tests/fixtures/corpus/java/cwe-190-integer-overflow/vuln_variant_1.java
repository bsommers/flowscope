public class vuln_variant_1 {
    public byte[] allocateBatch(int itemCount, int itemSize) {
        // GOLD: CWE-190
        int totalSize = itemCount * itemSize;
        return new byte[totalSize];
    }
}
