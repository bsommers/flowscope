import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class vuln_variant_2 {
    public Connection connect(String jdbcUrl, String dbUser) throws SQLException {
        return DriverManager.getConnection(jdbcUrl, dbUser, dbPassword());
    }

    private String dbPassword() {
        // GOLD: CWE-798
        return "hunter2_placeholder_password";
    }
}
