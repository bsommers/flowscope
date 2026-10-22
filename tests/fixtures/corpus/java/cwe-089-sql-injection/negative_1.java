import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

public class negative_1 {
    public void findUser(Connection conn, String userId) throws SQLException {
        PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        stmt.setString(1, userId);
        stmt.executeQuery();
    }
}
