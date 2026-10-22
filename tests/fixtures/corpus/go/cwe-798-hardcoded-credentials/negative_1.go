package negative_1

import (
	"database/sql"
	"errors"
	"os"
)

func Connect(driverName, dsnPrefix string) (*sql.DB, error) {
	password := os.Getenv("DB_PASSWORD")
	if password == "" {
		return nil, errors.New("DB_PASSWORD environment variable not set")
	}
	return sql.Open(driverName, dsnPrefix+password)
}
