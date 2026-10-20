public class negative_1 {
    // Safe alternative: only a fixed set of named operations is supported, never arbitrary
    // script text.
    public double evaluateFormula(String operationName, double a, double b) {
        switch (operationName) {
            case "add":
                return a + b;
            case "subtract":
                return a - b;
            case "multiply":
                return a * b;
            default:
                throw new IllegalArgumentException("unsupported operation: " + operationName);
        }
    }
}
