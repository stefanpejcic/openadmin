package paneldb

import "database/sql"

// every site_name, always queried fresh
// sites of one reseller's users
const resellerSites = ` FROM sites s JOIN domains d ON d.domain_id = s.domain_id JOIN users u ON u.id = d.user_id WHERE u.owner = ?`

// ListSiteNames is every site, or only those of a reseller's accounts
func ListSiteNames(db *sql.DB, resellerOwner string) ([]string, error) {
	query := `SELECT site_name FROM sites`
	var args []interface{}
	if resellerOwner != "" {
		query = `SELECT s.site_name` + resellerSites
		args = append(args, resellerOwner)
	}
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanStringColumn(rows)
}

// LIKE '%query%' capped at 5, the caller caps the total at 10
func SearchSiteNames(db *sql.DB, query, resellerOwner string) ([]string, error) {
	q, args := `SELECT site_name FROM sites WHERE site_name LIKE ? LIMIT 5`, []interface{}{"%" + query + "%"}
	if resellerOwner != "" {
		q, args = `SELECT s.site_name`+resellerSites+` AND s.site_name LIKE ? LIMIT 5`, []interface{}{resellerOwner, "%" + query + "%"}
	}
	rows, err := db.Query(q, args...)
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
