public class vuln_variant_1 {
    public void renderGreeting(String username, java.io.PrintWriter out) {
        // GOLD: CWE-079
        out.println("<h1>Welcome, " + username + "</h1>");
    }
}
