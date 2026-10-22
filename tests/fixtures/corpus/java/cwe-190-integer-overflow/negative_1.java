public class negative_1 {
    public byte[] allocateBatch(int itemCount, int itemSize) {
        int totalSize = Math.multiplyExact(itemCount, itemSize);
        return new byte[totalSize];
    }
}
