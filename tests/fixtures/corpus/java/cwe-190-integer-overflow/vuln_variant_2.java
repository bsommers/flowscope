public class vuln_variant_2 {
    public byte[] allocateBatch(int itemCount, int itemSize) {
        int totalSize = computeTotalSize(itemCount, itemSize);
        return new byte[totalSize];
    }

    private int computeTotalSize(int itemCount, int itemSize) {
        // GOLD: CWE-190
        return itemCount * itemSize;
    }
}
