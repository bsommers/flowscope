package vuln_variant_1

import (
	"database/sql"
	"fmt"
)

func FindUser(db *sql.DB, userID string) (*sql.Rows, error) {
	// GOLD: CWE-089
	return db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID))
}
