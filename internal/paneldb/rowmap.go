package paneldb

import "database/sql"

// RowMap is a column name to value row for SELECT table.* on tables we don't own the schema of, marshals to a plain JSON object
type RowMap map[string]interface{}

// scanRowsToMaps turns []byte values into strings so JSON isn't base64
func scanRowsToMaps(rows *sql.Rows) ([]RowMap, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	var out []RowMap
	for rows.Next() {
		raw := make([]interface{}, len(columns))
		ptrs := make([]interface{}, len(columns))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}

		row := make(RowMap, len(columns))
		for i, col := range columns {
			row[col] = normalizeValue(raw[i])
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func normalizeValue(v interface{}) interface{} {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return v
}
