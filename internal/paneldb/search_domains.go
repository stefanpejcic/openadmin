package paneldb

import (
	"database/sql"
	"strings"
)

// FoundDomain is a search result, the domain and the account it belongs to
type FoundDomain struct {
	Name, Owner string
}

const maxFoundDomains = 8

var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// SearchDomains finds hosted domains by a part of the name, the exact one first, then the ones that start with it.
// A reseller gets only the domains of their own accounts.
func SearchDomains(db *sql.DB, query, resellerOwner string) ([]FoundDomain, error) {
	part := likeEscape.Replace(query)
	q := `SELECT d.domain_url, u.username FROM domains d JOIN users u ON u.id = d.user_id WHERE d.domain_url LIKE ?`
	args := []interface{}{"%" + part + "%"}
	if resellerOwner != "" {
		q += ` AND u.owner = ?`
		args = append(args, resellerOwner)
	}
	q += ` ORDER BY d.domain_url = ? DESC, d.domain_url LIKE ? DESC, LENGTH(d.domain_url), d.domain_url LIMIT ?`
	rows, err := db.Query(q, append(args, query, part+"%", maxFoundDomains)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []FoundDomain
	for rows.Next() {
		var d FoundDomain
		if err := rows.Scan(&d.Name, &d.Owner); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
