// Package pg is the Postgres mini MCP ("the archivist").
//
// Safety does not depend on parsing SQL. Every agent query runs as the
// configured read-only role, on a session with default_transaction_read_only,
// inside an explicit READ ONLY transaction, with a statement timeout and a row
// cap. Postgres itself refuses writes. Writes are only possible through
// pg_execute, which exists only when a separate write role is configured and
// which the gateway puts behind a human approval.
package pg

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/gateway"
	"github.com/shaznishiraz/minimcps/internal/policy"
	"github.com/shaznishiraz/minimcps/internal/secrets"
)

// Plugin is the Postgres plugin.
type Plugin struct {
	cfg   config.Postgres
	read  *pgxpool.Pool
	write *pgxpool.Pool // nil unless writeUser is configured
}

// Open connects the read pool (and the write pool if configured).
func Open(ctx context.Context, cfg config.Postgres, s secrets.Store) (*Plugin, error) {
	p := &Plugin{cfg: cfg}
	var err error
	if p.read, err = pool(ctx, cfg, cfg.User, cfg.PasswordSecret, s, true); err != nil {
		return nil, err
	}
	if cfg.WriteUser != "" {
		if p.write, err = pool(ctx, cfg, cfg.WriteUser, cfg.WritePasswordSecret, s, false); err != nil {
			p.read.Close()
			return nil, err
		}
	}
	return p, nil
}

func pool(ctx context.Context, cfg config.Postgres, user, secretName string, s secrets.Store, readOnly bool) (*pgxpool.Pool, error) {
	// Every value here was validated by config (plain identifiers, no spaces),
	// so this key/value string cannot be used to inject other settings.
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=%s application_name=minimcps connect_timeout=5",
		cfg.Host, cfg.Port, cfg.Database, user, cfg.SSLMode)
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("postgres config: %w", err)
	}
	if secretName != "" {
		pw, err := s.Get(secretName)
		if err != nil {
			return nil, err
		}
		pc.ConnConfig.Password = pw
	}
	if readOnly {
		pc.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	}
	pc.MaxConns = 4
	pc.MaxConnIdleTime = 2 * time.Minute
	pl, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("postgres connect: %w", err)
	}
	return pl, nil
}

func (p *Plugin) Name() string { return "postgres" }

func (p *Plugin) Close() {
	p.read.Close()
	if p.write != nil {
		p.write.Close()
	}
}

// Health describes the connection and warns about risky role rights.
type Health struct {
	User            string `json:"user"`
	ServerVersion   string `json:"serverVersion"`
	Database        string `json:"database"`
	Tables          int    `json:"tablesVisible"`
	WritableTables  int    `json:"tablesRoleCanModify"`
	Superuser       bool   `json:"superuser"`
	WritesAvailable bool   `json:"writesAvailable"`
}

// Check connects and inspects the read role without changing anything.
func (p *Plugin) Check(ctx context.Context) (Health, error) {
	var h Health
	err := p.readTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT current_user, current_setting('server_version'), current_database(),
			  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			    WHERE c.relkind IN ('r','p','v','m') AND n.nspname NOT IN ('pg_catalog','information_schema')
			      AND n.nspname NOT LIKE 'pg_toast%' AND has_table_privilege(c.oid, 'SELECT')),
			  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			    WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema')
			      AND n.nspname NOT LIKE 'pg_toast%'
			      AND has_table_privilege(c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')),
			  (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)`).
			Scan(&h.User, &h.ServerVersion, &h.Database, &h.Tables, &h.WritableTables, &h.Superuser)
	})
	h.WritesAvailable = p.write != nil
	return h, err
}

// Tools lists what the agent can call.
func (p *Plugin) Tools() []gateway.Tool {
	ts := []gateway.Tool{
		{
			Name:        "pg_list_schemas",
			Description: "List schemas in the database with how many tables and views each has.",
			Kind:        policy.Read,
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if err := decode(args, &struct{}{}); err != nil {
					return nil, err
				}
				return p.query(ctx, `
					SELECT n.nspname AS schema, count(c.oid) AS tables
					FROM pg_namespace n LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relkind IN ('r','p','v','m')
					WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%'
					GROUP BY 1 ORDER BY 1`)
			},
		},
		{
			Name:        "pg_list_tables",
			Description: "List tables and views, with estimated row counts and comments. Optionally filter by schema.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"schema":{"type":"string","description":"Schema name; omit for all"}},"additionalProperties":false}`),
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var in struct {
					Schema string `json:"schema"`
				}
				if err := decode(args, &in); err != nil {
					return nil, err
				}
				return p.query(ctx, `
					SELECT n.nspname AS schema, c.relname AS name,
					  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'partitioned table' WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' END AS kind,
					  GREATEST(c.reltuples, 0)::bigint AS estimated_rows, obj_description(c.oid, 'pg_class') AS comment
					FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
					WHERE c.relkind IN ('r','p','v','m') AND n.nspname NOT IN ('pg_catalog','information_schema')
					  AND n.nspname NOT LIKE 'pg_toast%' AND ($1 = '' OR n.nspname = $1)
					ORDER BY 1, 2`, in.Schema)
			},
		},
		{
			Name:        "pg_describe_table",
			Description: "Describe a table: columns with types, nullability, defaults and comments; primary key; foreign keys in and out; indexes. Use it to map tables to EF Core entities.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"schema":{"type":"string","default":"public"},"table":{"type":"string"}},"required":["table"],"additionalProperties":false}`),
			Run:         p.describe,
		},
		{
			Name:        "pg_sample_rows",
			Description: "Return up to 50 rows from a table. Sensitive columns are masked.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"schema":{"type":"string","default":"public"},"table":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":50,"default":10}},"required":["table"],"additionalProperties":false}`),
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var in struct {
					Schema string `json:"schema"`
					Table  string `json:"table"`
					Limit  int    `json:"limit"`
				}
				if err := decode(args, &in); err != nil {
					return nil, err
				}
				if in.Schema == "" {
					in.Schema = "public"
				}
				if in.Limit <= 0 || in.Limit > 50 {
					in.Limit = 10
				}
				if in.Table == "" {
					return nil, errors.New("table is required")
				}
				sql := "SELECT * FROM " + pgx.Identifier{in.Schema, in.Table}.Sanitize() + " LIMIT $1"
				return p.query(ctx, sql, in.Limit)
			},
		},
		{
			Name: "pg_query",
			Description: "Run one read-only SQL statement and return rows as JSON. Runs in a READ ONLY transaction with a timeout and row cap; " +
				"sensitive columns are masked. Use $1, $2… with params for values.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"},"params":{"type":"array","items":{}}},"required":["sql"],"additionalProperties":false}`),
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var in sqlArgs
				if err := decode(args, &in); err != nil {
					return nil, err
				}
				return p.query(ctx, in.SQL, in.Params...)
			},
		},
		{
			Name:        "pg_explain",
			Description: "Show the query plan for one SQL statement (EXPLAIN, without ANALYZE: the statement is not executed).",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"},"params":{"type":"array","items":{}}},"required":["sql"],"additionalProperties":false}`),
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var in sqlArgs
				if err := decode(args, &in); err != nil {
					return nil, err
				}
				return p.query(ctx, "EXPLAIN (FORMAT JSON) "+in.SQL, in.Params...)
			},
		},
	}
	if p.write != nil {
		ts = append(ts, gateway.Tool{
			Name: "pg_execute",
			Description: "Run one INSERT, UPDATE or DELETE as the project's write role. The user sees a dry run (rolled back) and must approve " +
				"before it is committed. Use $1, $2… with params for values.",
			Kind:        policy.Write,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"},"params":{"type":"array","items":{}}},"required":["sql"],"additionalProperties":false}`),
			Preview: func(ctx context.Context, args json.RawMessage) (string, error) {
				n, err := p.exec(ctx, args, false)
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("dry run: %d row(s) affected, rolled back", n), nil
			},
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				n, err := p.exec(ctx, args, true)
				if err != nil {
					return nil, err
				}
				return map[string]any{"rowsAffected": n, "committed": true}, nil
			},
		})
	}
	return ts
}

type sqlArgs struct {
	SQL    string `json:"sql"`
	Params []any  `json:"params"`
}

// Result is a query result.
type Result struct {
	Columns   []string         `json:"columns"`
	Rows      []map[string]any `json:"rows"`
	RowCount  int              `json:"rowCount"`
	Truncated bool             `json:"truncated,omitempty"`
	Masked    []string         `json:"maskedColumns,omitempty"`
}

func (p *Plugin) readTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := p.read.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return friendly(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", p.cfg.StatementTimeoutMs)); err != nil {
		return friendly(err)
	}
	// Run a query before the agent's statement. Once a transaction has taken a
	// snapshot, Postgres refuses SET TRANSACTION READ WRITE (SQLSTATE 25001), so
	// the agent cannot switch this transaction out of READ ONLY. The transaction
	// is always rolled back, which also undoes any session-level SET it ran.
	if _, err := tx.Exec(ctx, "SELECT 1"); err != nil {
		return friendly(err)
	}
	return friendly(fn(tx))
}

func (p *Plugin) query(ctx context.Context, sql string, params ...any) (*Result, error) {
	if strings.TrimSpace(sql) == "" {
		return nil, errors.New("sql is empty")
	}
	var res *Result
	err := p.readTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sql, params...)
		if err != nil {
			return err
		}
		defer rows.Close()
		res = &Result{Rows: []map[string]any{}}
		mask := map[int]bool{}
		for i, f := range rows.FieldDescriptions() {
			res.Columns = append(res.Columns, f.Name)
			if p.masked(f.Name) {
				mask[i] = true
				res.Masked = append(res.Masked, f.Name)
			}
		}
		for rows.Next() {
			if len(res.Rows) >= p.cfg.RowLimit {
				res.Truncated = true
				break
			}
			vals, err := rows.Values()
			if err != nil {
				return err
			}
			row := make(map[string]any, len(vals))
			for i, v := range vals {
				if mask[i] && v != nil {
					row[res.Columns[i]] = "•••• masked"
					continue
				}
				row[res.Columns[i]] = jsonValue(v)
			}
			res.Rows = append(res.Rows, row)
		}
		res.RowCount = len(res.Rows)
		return rows.Err()
	})
	return res, err
}

func (p *Plugin) exec(ctx context.Context, args json.RawMessage, commit bool) (int64, error) {
	var in sqlArgs
	if err := decode(args, &in); err != nil {
		return 0, err
	}
	if strings.TrimSpace(in.SQL) == "" {
		return 0, errors.New("sql is empty")
	}
	tx, err := p.write.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		return 0, friendly(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", p.cfg.StatementTimeoutMs)); err != nil {
		return 0, friendly(err)
	}
	tag, err := tx.Exec(ctx, in.SQL, in.Params...)
	if err != nil {
		return 0, friendly(err)
	}
	if !tag.Insert() && !tag.Update() && !tag.Delete() {
		return 0, fmt.Errorf("pg_execute only runs INSERT, UPDATE or DELETE (got %s); nothing was changed", strings.Fields(tag.String())[0])
	}
	if commit {
		if err := tx.Commit(ctx); err != nil {
			return 0, friendly(err)
		}
	}
	return tag.RowsAffected(), nil
}

func (p *Plugin) describe(ctx context.Context, args json.RawMessage) (any, error) {
	var in struct {
		Schema string `json:"schema"`
		Table  string `json:"table"`
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Schema == "" {
		in.Schema = "public"
	}
	if in.Table == "" {
		return nil, errors.New("table is required")
	}
	out := map[string]any{"schema": in.Schema, "table": in.Table}
	parts := []struct{ key, sql string }{
		{"columns", `
			SELECT a.attname AS name, format_type(a.atttypid, a.atttypmod) AS type, NOT a.attnotnull AS nullable,
			  pg_get_expr(d.adbin, d.adrelid) AS default, col_description(c.oid, a.attnum) AS comment
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
			LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
			WHERE n.nspname = $1 AND c.relname = $2 ORDER BY a.attnum`},
		{"constraints", `
			SELECT con.conname AS name,
			  CASE con.contype WHEN 'p' THEN 'primary key' WHEN 'f' THEN 'foreign key' WHEN 'u' THEN 'unique' WHEN 'c' THEN 'check' ELSE con.contype::text END AS kind,
			  pg_get_constraintdef(con.oid) AS definition
			FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = $2 ORDER BY 2, 1`},
		{"referencedBy", `
			SELECT src_n.nspname AS schema, src.relname AS table, con.conname AS name, pg_get_constraintdef(con.oid) AS definition
			FROM pg_constraint con JOIN pg_class tgt ON tgt.oid = con.confrelid JOIN pg_namespace n ON n.oid = tgt.relnamespace
			JOIN pg_class src ON src.oid = con.conrelid JOIN pg_namespace src_n ON src_n.oid = src.relnamespace
			WHERE con.contype = 'f' AND n.nspname = $1 AND tgt.relname = $2 ORDER BY 1, 2`},
		{"indexes", `
			SELECT indexname AS name, indexdef AS definition FROM pg_indexes WHERE schemaname = $1 AND tablename = $2 ORDER BY 1`},
	}
	for _, q := range parts {
		r, err := p.query(ctx, q.sql, in.Schema, in.Table)
		if err != nil {
			return nil, err
		}
		if q.key == "columns" && r.RowCount == 0 {
			return nil, fmt.Errorf("table %s.%s not found or not visible to this role", in.Schema, in.Table)
		}
		out[q.key] = r.Rows
	}
	return out, nil
}

func (p *Plugin) masked(col string) bool {
	c := strings.ToLower(col)
	for _, m := range p.cfg.MaskColumns {
		if m != "" && strings.Contains(c, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// friendly turns Postgres errors into messages an agent can act on.
func friendly(err error) error {
	if err == nil {
		return nil
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "25006": // read_only_sql_transaction
			return errors.New("this statement changes data, and this tool is read-only. Use pg_execute if it is offered " +
				"(the user must approve it); otherwise ask the user to run it")
		case "57014": // query_canceled (statement_timeout)
			return errors.New("query took longer than the statement timeout and was cancelled; add a WHERE clause, LIMIT or an index")
		case "42501": // insufficient_privilege
			return fmt.Errorf("permission denied for this role: %s", pe.Message)
		}
		msg := pe.Message
		if pe.Hint != "" {
			msg += " (hint: " + pe.Hint + ")"
		}
		return fmt.Errorf("postgres %s: %s", pe.Code, msg)
	}
	if strings.Contains(err.Error(), "cannot insert multiple commands into a prepared statement") {
		return errors.New("send one SQL statement per call")
	}
	return err
}

func jsonValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case [16]byte:
		return fmt.Sprintf("%x-%x-%x-%x-%x", x[0:4], x[4:6], x[6:8], x[8:10], x[10:16])
	case []byte:
		if len(x) > 64 {
			return fmt.Sprintf("<%d bytes>", len(x))
		}
		return "\\x" + hex.EncodeToString(x)
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	}
	if _, err := json.Marshal(v); err != nil {
		return fmt.Sprint(v)
	}
	return v
}

// decode parses tool arguments strictly: unknown fields are an error.
func decode(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}
