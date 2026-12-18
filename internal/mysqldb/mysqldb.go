// Package mysqldb opens the panel's MySQL database using the [client]
// group of /etc/my.cnf, with no explicit host/user/password/database
// arguments -- all of it comes from the option file.
package mysqldb

import (
	"bufio"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// var so tests can use a fixture, the real file has root-only credentials
var OptionFilePath = "/etc/my.cnf"

// parseOptionFile reads [section], key=value with optional quotes and #/; comments, enough for [client] incl its database key
func parseOptionFile(path string, groups ...string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	wanted := make(map[string]bool, len(groups))
	for _, g := range groups {
		wanted[g] = true
	}

	values := map[string]string{}
	section := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			continue
		}
		if !wanted[section] {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if key != "" {
			values[key] = value
		}
	}
	return values, scanner.Err()
}

// Open reads [client] and returns a *sql.DB that's never nil, main.go keeps going on error and queries just fail
func Open() (*sql.DB, error) {
	values, parseErr := parseOptionFile(OptionFilePath, "client")
	if parseErr != nil {
		values = map[string]string{}
	}

	cfg := mysql.NewConfig()
	cfg.User = values["user"]
	cfg.Passwd = values["password"]
	cfg.DBName = values["database"]
	cfg.ParseTime = true
	// no timeouts = hangs forever at boot when conmon holds 3306 but doesn't forward yet
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = 30 * time.Second
	cfg.WriteTimeout = 30 * time.Second
	cfg.Params = map[string]string{"charset": "utf8mb4"}

	if socket, ok := values["socket"]; ok && socket != "" {
		cfg.Net = "unix"
		cfg.Addr = socket
	} else {
		host := values["host"]
		if host == "" {
			host = "127.0.0.1"
		}
		port := "3306"
		if p, ok := values["port"]; ok && p != "" {
			if _, err := strconv.Atoi(p); err == nil {
				port = p
			}
		}
		cfg.Net = "tcp"
		cfg.Addr = host + ":" + port
	}

	// sql.Open doesn't connect, so MySQL being down at startup doesn't stop us
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, err
	}
	// a couple of connections are plenty for the panel, idle ones are closed instead of kept open forever
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(5 * time.Minute)
	if parseErr != nil {
		return db, fmt.Errorf("reading %s: %w", OptionFilePath, parseErr)
	}
	return db, nil
}
