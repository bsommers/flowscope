public class negative_1 {
    private static final int MAX_BUFFER_SIZE = 1 << 20;

    public byte[] allocateBuffer(int requestedSize) {
        if (requestedSize < 0 || requestedSize > MAX_BUFFER_SIZE) {
            throw new IllegalArgumentException("requestedSize out of bounds");
        }
        return new byte[requestedSize];
    }
}
