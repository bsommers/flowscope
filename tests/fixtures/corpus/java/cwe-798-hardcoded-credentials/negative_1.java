import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class negative_1 {
    public Connection connect(String jdbcUrl, String dbUser) throws SQLException {
        String password = System.getenv("DB_PASSWORD");
        if (password == null) {
            throw new IllegalStateException("DB_PASSWORD environment variable not set");
        }
        return DriverManager.getConnection(jdbcUrl, dbUser, password);
    }
}
