import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public class vuln_variant_1 {
    public void findUser(Connection conn, String userId) throws SQLException {
        Statement stmt = conn.createStatement();
        // GOLD: CWE-089
        stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
    }
}
