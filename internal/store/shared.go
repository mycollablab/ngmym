package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// Clustering copies the configuration between nodes as a whole: every table
// that describes what nginx should serve and who may sign in. What belongs
// to one node only is left out: sessions, OAuth refresh tokens, the activity log, the history of
// applied configurations, where that node's admin interface is published,
// and the cluster membership bookkeeping of the node itself.

// sharedTables lists the tables that travel, parents before children.
// "skip" names columns that change on a node without being a configuration
// change (they would make every node look different from every other).
var sharedTables = []struct {
	name string
	skip []string
}{
	{name: "users"},
	{name: "api_tokens", skip: []string{"last_used_at"}},
	{name: "user_identities"},
	{name: "oauth_clients"},
	{name: "oauth_consents"},
	// oauth_refresh_tokens stay on the node that issued them: they rotate on
	// every use, and whole-table syncing would let a rotation on one node
	// overwrite a revocation made on another. What revokes them is shared
	// (consents, clients, users.tokens_revoked_at) and checked on refresh.
	{name: "acme_cas"},
	{name: "acme_accounts"},
	{name: "dns_credentials"},
	{name: "certificates"},
	{name: "certificate_domains"},
	{name: "access_lists"},
	{name: "access_list_rules"},
	{name: "access_list_users"},
	{name: "proxy_hosts"},
	{name: "proxy_host_upstreams"},
	{name: "proxy_host_locations"},
	{name: "proxy_host_headers"},
	{name: "proxy_host_files"},
	{name: "redirection_hosts"},
	{name: "dead_hosts"},
	{name: "host_domains"},
	{name: "streams"},
	{name: "error_pages"},
	{name: "id_floor"},
}

// localSetting reports whether a settings key belongs to this node alone.
func localSetting(key string) bool {
	return key == adminSiteKey || key == mcpSiteKey || key == "auth.setup_token_hash" || strings.HasPrefix(key, "cluster.local.")
}

// SharedTable is the content of one table: column names and rows.
type SharedTable struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

// Shared is the configuration as it travels between nodes.
type Shared struct {
	Schema   int               `json:"schema"` // PRAGMA user_version; nodes must agree
	Tables   []SharedTable     `json:"tables"`
	Settings map[string]string `json:"settings"` // raw JSON values of the shared settings
}

// blob marks a value that is bytes, so it comes back as bytes.
type blob struct {
	B string `json:"$b"`
}

// ExportShared reads the shared configuration in one consistent snapshot.
// The same configuration always exports to the same bytes when encoded.
func (s *Store) ExportShared(ctx context.Context) (Shared, error) {
	out := Shared{Settings: map[string]string{}}
	err := s.read(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&out.Schema); err != nil {
			return err
		}
		for _, t := range sharedTables {
			cols, err := tableColumns(ctx, tx, t.name, t.skip)
			if err != nil {
				return err
			}
			rows, err := tx.QueryContext(ctx, "SELECT "+strings.Join(cols, ", ")+" FROM "+t.name+" ORDER BY rowid")
			if err != nil {
				return err
			}
			st := SharedTable{Name: t.name, Columns: cols, Rows: [][]any{}}
			for rows.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rows.Scan(ptrs...); err != nil {
					rows.Close()
					return err
				}
				for i, v := range vals {
					if b, ok := v.([]byte); ok {
						vals[i] = blob{base64.StdEncoding.EncodeToString(b)}
					}
				}
				st.Rows = append(st.Rows, vals)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			out.Tables = append(out.Tables, st)
		}
		rows, err := tx.QueryContext(ctx, "SELECT key, value FROM settings ORDER BY key")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			if !localSetting(k) {
				out.Settings[k] = v
			}
		}
		return rows.Err()
	})
	return out, err
}

func tableColumns(ctx context.Context, tx *sql.Tx, table string, skip []string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT name FROM pragma_table_info(?) ORDER BY cid", table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []string
next:
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		for _, s := range skip {
			if s == c {
				continue next
			}
		}
		cols = append(cols, c)
	}
	if len(cols) == 0 {
		return nil, fmt.Errorf("table %s has no columns", table)
	}
	return cols, rows.Err()
}

// DecodeShared reads a Shared from its JSON form, keeping integers exact and
// bytes as bytes.
func DecodeShared(data []byte) (Shared, error) {
	var out Shared
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return out, err
	}
	for _, t := range out.Tables {
		for _, row := range t.Rows {
			for i, v := range row {
				switch x := v.(type) {
				case json.Number:
					if n, err := x.Int64(); err == nil {
						row[i] = n
					} else if f, err := x.Float64(); err == nil {
						row[i] = f
					}
				case map[string]any:
					b64, _ := x["$b"].(string)
					b, err := base64.StdEncoding.DecodeString(b64)
					if err != nil {
						return out, fmt.Errorf("table %s: bad binary value", t.Name)
					}
					row[i] = b
				}
			}
		}
	}
	return out, nil
}

// ErrSchemaMismatch means the other node runs a different version of ngmym.
var ErrSchemaMismatch = fmt.Errorf("the nodes run different versions of ngmym")

// ImportShared replaces this node's shared configuration with in, in one
// transaction. Sessions of users who still exist are kept.
func (s *Store) ImportShared(ctx context.Context, in Shared) error {
	known := map[string]bool{}
	for _, t := range sharedTables {
		known[t.name] = true
	}
	byName := map[string]SharedTable{}
	for _, t := range in.Tables {
		if !known[t.Name] {
			return fmt.Errorf("unknown table %q", t.Name)
		}
		byName[t.Name] = t
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		var schema int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
			return err
		}
		if schema != in.Schema {
			return fmt.Errorf("%w (schema %d here, %d there)", ErrSchemaMismatch, schema, in.Schema)
		}
		// Rows are replaced table by table; references are checked once, at
		// the end, when everything is in place again.
		if _, err := tx.ExecContext(ctx, "PRAGMA defer_foreign_keys = ON"); err != nil {
			return err
		}
		// Users are updated in place: deleting and re-creating them would
		// end everybody's session on every sync.
		if err := importUsers(ctx, tx, byName["users"]); err != nil {
			return err
		}
		for i := len(sharedTables) - 1; i >= 0; i-- {
			if name := sharedTables[i].name; name != "users" {
				if _, err := tx.ExecContext(ctx, "DELETE FROM "+name); err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
			}
		}
		// Deleting rows records their ids as used (see migration 0008); the
		// incoming record of used ids replaces that.
		if _, err := tx.ExecContext(ctx, "DELETE FROM id_floor"); err != nil {
			return err
		}
		for _, t := range sharedTables {
			if t.name == "users" {
				continue
			}
			if err := insertRows(ctx, tx, byName[t.name], t.name, t.skip, ""); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, "SELECT key FROM settings")
		if err != nil {
			return err
		}
		var drop []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				rows.Close()
				return err
			}
			if _, keep := in.Settings[k]; !keep && !localSetting(k) {
				drop = append(drop, k)
			}
		}
		rows.Close()
		for _, k := range drop {
			if _, err := tx.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", k); err != nil {
				return err
			}
		}
		for k, v := range in.Settings {
			if localSetting(k) {
				continue
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

func importUsers(ctx context.Context, tx *sql.Tx, t SharedTable) error {
	idCol := -1
	for i, c := range t.Columns {
		if c == "id" {
			idCol = i
		}
	}
	if len(t.Rows) > 0 && idCol < 0 {
		return fmt.Errorf("users: no id column")
	}
	keep := map[int64]bool{}
	for _, r := range t.Rows {
		if id, ok := r[idCol].(int64); ok {
			keep[id] = true
		}
	}
	rows, err := tx.QueryContext(ctx, "SELECT id FROM users")
	if err != nil {
		return err
	}
	var gone []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		if !keep[id] {
			gone = append(gone, id)
		}
	}
	rows.Close()
	for _, id := range gone {
		if _, err := tx.ExecContext(ctx, "UPDATE config_revisions SET created_by = NULL WHERE created_by = ?", id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id); err != nil {
			return err
		}
	}
	// An id that now belongs to somebody else (another email) must not keep
	// the previous owner's sessions.
	emailCol := -1
	for i, c := range t.Columns {
		if c == "email" {
			emailCol = i
		}
	}
	for _, r := range t.Rows {
		if emailCol < 0 {
			break
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ? AND user_id IN (SELECT id FROM users WHERE id = ? AND lower(email) <> lower(?))",
			r[idCol], r[idCol], r[emailCol]); err != nil {
			return err
		}
	}
	// A user whose email moved to another id would collide while both rows
	// are being rewritten; emails are parked first.
	if _, err := tx.ExecContext(ctx, "UPDATE users SET email = '~sync~' || id || '~' || email"); err != nil {
		return err
	}
	var set []string
	for _, c := range t.Columns {
		if c != "id" {
			set = append(set, c+" = excluded."+c)
		}
	}
	upsert := ""
	if len(set) > 0 {
		upsert = " ON CONFLICT(id) DO UPDATE SET " + strings.Join(set, ", ")
	}
	return insertRows(ctx, tx, t, "users", nil, upsert)
}

func insertRows(ctx context.Context, tx *sql.Tx, t SharedTable, name string, skip []string, suffix string) error {
	if len(t.Rows) == 0 {
		return nil
	}
	have, err := tableColumns(ctx, tx, name, skip)
	if err != nil {
		return err
	}
	ok := map[string]bool{}
	for _, c := range have {
		ok[c] = true
	}
	for _, c := range t.Columns {
		if !ok[c] {
			return fmt.Errorf("%s: unknown column %q", name, c)
		}
	}
	q := "INSERT INTO " + name + " (" + strings.Join(t.Columns, ", ") + ") VALUES (" + strings.TrimSuffix(strings.Repeat("?, ", len(t.Columns)), ", ") + ")" + suffix
	stmt, err := tx.PrepareContext(ctx, q)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	defer stmt.Close()
	for _, r := range t.Rows {
		if len(r) != len(t.Columns) {
			return fmt.Errorf("%s: a row has %d values for %d columns", name, len(r), len(t.Columns))
		}
		if _, err := stmt.ExecContext(ctx, r...); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}
