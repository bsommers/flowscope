public class vuln_variant_3 {
    public void renderGreeting(String username, java.io.PrintWriter out) {
        // GOLD: CWE-079
        out.println(String.format("<h1>Welcome, %s</h1>", username));
    }
}
