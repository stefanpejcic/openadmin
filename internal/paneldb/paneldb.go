// Package paneldb has the queries on the panel's MySQL database.
package paneldb

import (
	"context"
	"database/sql"
)

// Counts holds the dashboard's top-line user/plan/site/domain totals.
type Counts struct {
	UserCount   int
	PlanCount   int
	SiteCount   int
	DomainCount int
}

// GetCounts returns the dashboard's top-line user/plan/site/domain totals.
func GetCounts(db *sql.DB) (Counts, error) {
	return GetCountsContext(context.Background(), db)
}

// GetCountsContext is GetCounts for a page that can't wait forever
func GetCountsContext(ctx context.Context, db *sql.DB) (Counts, error) {
	var c Counts
	err := db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM users) AS user_count,
			(SELECT COUNT(*) FROM plans) AS plan_count,
			(SELECT COUNT(*) FROM sites) AS site_count,
			(SELECT COUNT(*) FROM domains) AS domain_count
	`).Scan(&c.UserCount, &c.PlanCount, &c.SiteCount, &c.DomainCount)
	return c, err
}

// user and plan counts, decides if a core container that isn't running is not initialized yet or really down
func GetUserAndPlanCount(db *sql.DB) (userCount, planCount int, err error) {
	err = db.QueryRow(`SELECT (SELECT COUNT(*) FROM users) AS user_count, (SELECT COUNT(*) FROM plans) AS plan_count`).
		Scan(&userCount, &planCount)
	return userCount, planCount, err
}
