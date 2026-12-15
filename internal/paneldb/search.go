package paneldb

import "database/sql"

// every site_name, always queried fresh
func ListSiteNames(db *sql.DB) ([]string, error) {
	rows, err := db.Query(`SELECT site_name FROM sites`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanStringColumn(rows)
}

// LIKE '%query%' capped at 5, the caller caps the total at 10
func SearchSiteNames(db *sql.DB, query string) ([]string, error) {
	rows, err := db.Query(`SELECT site_name FROM sites WHERE site_name LIKE ? LIMIT 5`, "%"+query+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanStringColumn(rows)
}

// just usernames, optionally only a reseller's accounts, GetAllUsers is the full rows one
func ListUsernames(db *sql.DB, resellerOwner string) ([]string, error) {
	query := `SELECT username FROM users`
	var args []interface{}
	if resellerOwner != "" {
		query += ` WHERE owner = ?`
		args = append(args, resellerOwner)
	}
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanStringColumn(rows)
}

// LIKE '%query%' capped at 5, optionally only a reseller's accounts
func SearchUsernames(db *sql.DB, query, resellerOwner string) ([]string, error) {
	sqlQuery := `SELECT username FROM users WHERE username LIKE ?`
	args := []interface{}{"%" + query + "%"}
	if resellerOwner != "" {
		sqlQuery += ` AND owner = ?`
		args = append(args, resellerOwner)
	}
	sqlQuery += ` LIMIT 5`

	rows, err := db.Query(sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanStringColumn(rows)
}

func scanStringColumn(rows *sql.Rows) ([]string, error) {
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
