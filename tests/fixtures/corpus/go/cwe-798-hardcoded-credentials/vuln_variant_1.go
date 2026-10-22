package vuln_variant_1

import "database/sql"

// GOLD: CWE-798
const dbPassword = "hunter2_placeholder_password"

func Connect(driverName, dsnPrefix string) (*sql.DB, error) {
	return sql.Open(driverName, dsnPrefix+dbPassword)
}
