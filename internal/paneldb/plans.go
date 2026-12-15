package paneldb

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// var so tests can point it at a fixture
var ResellerConfigDir = "/etc/openpanel/openadmin/resellers"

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

// adds upsell_plan_id and upsell_url to plans, the installer owns that table so this is a best effort ALTER at startup (discussion #1079)
func EnsurePlansSchema(db *sql.DB) error {
	existing, err := plansColumns(db)
	if err != nil {
		return err
	}
	if !existing["upsell_plan_id"] {
		if _, err := db.Exec(`ALTER TABLE plans ADD COLUMN upsell_plan_id INT NULL DEFAULT NULL`); err != nil {
			return err
		}
	}
	if !existing["upsell_url"] {
		if _, err := db.Exec(`ALTER TABLE plans ADD COLUMN upsell_url VARCHAR(255) NULL DEFAULT NULL`); err != nil {
			return err
		}
	}
	return nil
}

func plansColumns(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query(`
		SELECT COLUMN_NAME FROM information_schema.columns
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'plans'
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	columns := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns[name] = true
	}
	return columns, rows.Err()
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
