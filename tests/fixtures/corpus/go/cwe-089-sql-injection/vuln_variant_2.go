package vuln_variant_2

import (
	"database/sql"
	"fmt"
)

func FindUser(db *sql.DB, userID string) (*sql.Rows, error) {
	query := buildQuery(userID)
	return db.Query(query)
}

func buildQuery(userID string) string {
	// GOLD: CWE-089
	return fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID)
}
