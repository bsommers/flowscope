package negative_1

import "database/sql"

func FindUser(db *sql.DB, userID string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE id = ?", userID)
}
