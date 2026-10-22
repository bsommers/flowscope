import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public class vuln_variant_2 {
    public void findUser(Connection conn, String userId) throws SQLException {
        Statement stmt = conn.createStatement();
        String query = buildQuery(userId);
        stmt.executeQuery(query);
    }

    private String buildQuery(String userId) {
        // GOLD: CWE-089
        return "SELECT * FROM users WHERE id = " + userId;
    }
}
