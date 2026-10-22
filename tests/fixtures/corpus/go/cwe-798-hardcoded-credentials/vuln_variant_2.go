package vuln_variant_2

import "database/sql"

func Connect(driverName, dsnPrefix string) (*sql.DB, error) {
	return sql.Open(driverName, dsnPrefix+dbPassword())
}

func dbPassword() string {
	// GOLD: CWE-798
	return "hunter2_placeholder_password"
}
