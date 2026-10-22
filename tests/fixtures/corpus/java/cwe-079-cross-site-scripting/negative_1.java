public class negative_1 {
    public void renderGreeting(String username, java.io.PrintWriter out) {
        String escaped = escapeHtml(username);
        out.println("<h1>Welcome, " + escaped + "</h1>");
    }

    private String escapeHtml(String input) {
        return input.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#x27;");
    }
}
