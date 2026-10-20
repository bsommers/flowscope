package vuln_variant_3

import "database/sql"

func FindUser(db *sql.DB, userID string) (*sql.Rows, error) {
	// GOLD: CWE-089
	return db.Query("SELECT * FROM users WHERE id = " + userID)
}
