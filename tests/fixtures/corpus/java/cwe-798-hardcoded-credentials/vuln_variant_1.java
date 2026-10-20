import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class vuln_variant_1 {
    // GOLD: CWE-798
    private static final String DB_PASSWORD = "hunter2_placeholder_password";

    public Connection connect(String jdbcUrl, String dbUser) throws SQLException {
        return DriverManager.getConnection(jdbcUrl, dbUser, DB_PASSWORD);
    }
}
