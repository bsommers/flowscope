public class vuln_variant_2 {
    public void renderGreeting(String username, java.io.PrintWriter out) {
        String html = buildGreetingHtml(username);
        out.println(html);
    }

    private String buildGreetingHtml(String username) {
        // GOLD: CWE-079
        return "<h1>Welcome, " + username + "</h1>";
    }
}
