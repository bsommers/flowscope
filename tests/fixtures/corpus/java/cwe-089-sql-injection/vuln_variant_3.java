import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

public class vuln_variant_3 {
    public void findUser(Connection conn, String userId) throws SQLException {
        Statement stmt = conn.createStatement();
        // GOLD: CWE-089
        stmt.executeQuery(String.format("SELECT * FROM users WHERE id = %s", userId));
    }
}
