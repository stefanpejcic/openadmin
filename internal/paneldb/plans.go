package paneldb

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// var so tests can point it at a fixture
var ResellerConfigDir = "/etc/openpanel/openadmin/resellers"

// ResellerPlansDir has the reseller packages
var ResellerPlansDir = "/etc/openpanel/openadmin/reseller_plans"

// ResellerTemplatePath is copied for new resellers
var ResellerTemplatePath = "/etc/openpanel/openadmin/config/reseller_template.json"

// PlanIDs is a reseller's allowed_plans list, older opencli wrote the ids as strings so both forms are accepted
type PlanIDs []int

func (p *PlanIDs) UnmarshalJSON(b []byte) error {
	var raw []interface{}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	ids := PlanIDs{}
	for _, v := range raw {
		switch t := v.(type) {
		case float64:
			ids = append(ids, int(t))
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
				ids = append(ids, n)
			}
		}
	}
	*p = ids
	return nil
}

// allowed_plans from <ResellerConfigDir>/<reseller>.json, (nil, false) when unset which means show no plans
func AllowedPlansForReseller(reseller string) ([]int, bool) {
	path := fmt.Sprintf("%s/%s.json", ResellerConfigDir, reseller)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var parsed struct {
		AllowedPlans PlanIDs `json:"allowed_plans"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.AllowedPlans) == 0 {
		return nil, false
	}
	return []int(parsed.AllowedPlans), true
}

// OwnPlansForReseller is the plans the reseller made themselves, own_plans from the same file, same rules as opencli's reseller.OwnPlans
func OwnPlansForReseller(reseller string) []int {
	type limits struct {
		AllowedPlans PlanIDs  `json:"allowed_plans"`
		OwnPlans     *PlanIDs `json:"own_plans"`
		Package      string   `json:"reseller_plan"`
	}
	read := func(path string) (l limits, ok bool) {
		raw, err := os.ReadFile(path)
		return l, err == nil && json.Unmarshal(raw, &l) == nil
	}
	l, ok := read(fmt.Sprintf("%s/%s.json", ResellerConfigDir, reseller))
	if !ok {
		return nil
	}
	if l.OwnPlans != nil {
		return []int(*l.OwnPlans)
	}
	// older files don't track it, what the reseller's package doesn't give is their own
	if l.Package == "" || strings.ContainsAny(l.Package, "/\\") {
		return nil
	}
	pkg, ok := read(fmt.Sprintf("%s/%s.json", ResellerPlansDir, l.Package))
	if !ok {
		return nil
	}
	var own []int
	for _, id := range l.AllowedPlans {
		if !slices.Contains(pkg.AllowedPlans, id) {
			own = append(own, id)
		}
	}
	return own
}

// every plan column plus user_count, limited to allowedPlanIDs, nil for admins
func GetAllPlansAndUserCount(db *sql.DB, allowedPlanIDs []int) ([]RowMap, error) {
	if allowedPlanIDs != nil && len(allowedPlanIDs) == 0 {
		return []RowMap{}, nil
	}
	query := `
		SELECT
			plans.*,
			COUNT(users.id) AS user_count
		FROM
			plans
		LEFT JOIN
			users ON users.plan_id = plans.id
	`
	var args []interface{}
	if allowedPlanIDs != nil {
		placeholders := make([]string, len(allowedPlanIDs))
		for i, id := range allowedPlanIDs {
			placeholders[i] = "?"
			args = append(args, id)
		}
		query += " WHERE plans.id IN (" + strings.Join(placeholders, ",") + ")"
	}
	query += " GROUP BY plans.id"

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRowsToMaps(rows)
}

// plain plan rows without user_count, limited to allowedPlanIDs
func GetAllPlans(db *sql.DB, allowedPlanIDs []int) ([]RowMap, error) {
	if allowedPlanIDs != nil && len(allowedPlanIDs) == 0 {
		return []RowMap{}, nil
	}
	query := "SELECT * FROM plans"
	var args []interface{}
	if allowedPlanIDs != nil {
		placeholders := make([]string, len(allowedPlanIDs))
		for i, id := range allowedPlanIDs {
			placeholders[i] = "?"
			args = append(args, id)
		}
		query += " WHERE plans.id IN (" + strings.Join(placeholders, ",") + ")"
	}

	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRowsToMaps(rows)
}

// PlanHasUsersNotOwnedBy is true when an account on planID belongs to someone other than owner, admin-owned accounts have no owner
func PlanHasUsersNotOwnedBy(db *sql.DB, planID, owner string) (bool, error) {
	var one int
	err := db.QueryRow(`SELECT 1 FROM users WHERE plan_id = ? AND (owner IS NULL OR owner <> ?) LIMIT 1`, planID, owner).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// PlanUserCount is how many accounts are on the plan
func PlanUserCount(db *sql.DB, planID string) (int, error) {
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE plan_id = ?`, planID).Scan(&n)
	return n, err
}

// PlanUsernames is up to limit accounts on the plan by name
func PlanUsernames(db *sql.DB, planID string, limit int) ([]string, error) {
	rows, err := db.Query(`SELECT username FROM users WHERE plan_id = ? ORDER BY username LIMIT ?`, planID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// GetPlanIDByName looks up a plan id by its unique name
func GetPlanIDByName(db *sql.DB, name string) (string, error) {
	var id string
	err := db.QueryRow(`SELECT id FROM plans WHERE name = ?`, name).Scan(&id)
	return id, err
}

// sets or clears upsell_plan_id and upsell_url, opencli doesn't know these columns so call it right after plan-create or plan-edit
func SetPlanUpsell(db *sql.DB, planID, upsellPlanID, upsellURL string) error {
	var upsellIDArg interface{}
	if upsellPlanID != "" {
		upsellIDArg = upsellPlanID
	}
	var upsellURLArg interface{}
	if upsellURL != "" {
		upsellURLArg = upsellURL
	}
	_, err := db.Exec(`UPDATE plans SET upsell_plan_id = ?, upsell_url = ? WHERE id = ?`,
		upsellIDArg, upsellURLArg, planID)
	return err
}

// GetPlanByID returns a single plan row by ID.
func GetPlanByID(db *sql.DB, planID string) (RowMap, error) {
	rows, err := db.Query(`SELECT * FROM plans WHERE id = ?`, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	maps, err := scanRowsToMaps(rows)
	if err != nil {
		return nil, err
	}
	if len(maps) == 0 {
		return nil, sql.ErrNoRows
	}
	return maps[0], nil
}
