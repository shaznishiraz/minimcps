package pg

// Integration tests against a real, throwaway Postgres. They run only when
// MINIMCPS_TEST_PG_ADMIN is set to a superuser DSN for a disposable cluster,
// for example: host=localhost port=54329 user=postgres dbname=postgres sslmode=disable
// The test creates its own database and roles and drops them afterwards.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/gateway"
	"github.com/shaznishiraz/minimcps/internal/secrets"
)

func setup(t *testing.T) (*Plugin, *pgx.Conn) {
	t.Helper()
	dsn := os.Getenv("MINIMCPS_TEST_PG_ADMIN")
	if dsn == "" {
		t.Skip("MINIMCPS_TEST_PG_ADMIN not set; skipping Postgres integration tests")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	db := fmt.Sprintf("minimcps_test_%d", time.Now().UnixNano())
	for _, s := range []string{
		"DROP ROLE IF EXISTS mcp_test_reader", "DROP ROLE IF EXISTS mcp_test_writer",
		"CREATE ROLE mcp_test_reader LOGIN PASSWORD 'reader-pw'",
		"CREATE ROLE mcp_test_writer LOGIN PASSWORD 'writer-pw'",
		"CREATE DATABASE " + db,
	} {
		if _, err := admin.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	t.Cleanup(func() {
		admin.Exec(ctx, "DROP DATABASE IF EXISTS "+db+" WITH (FORCE)")
		admin.Exec(ctx, "DROP ROLE IF EXISTS mcp_test_reader")
		admin.Exec(ctx, "DROP ROLE IF EXISTS mcp_test_writer")
		admin.Close(ctx)
	})

	cc := admin.Config().Copy()
	cc.Database = db
	dbc, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbc.Close(ctx) })
	for _, s := range []string{
		`CREATE TABLE orders (id int PRIMARY KEY, status text NOT NULL, customer_email text)`,
		`COMMENT ON TABLE orders IS 'Customer orders'`,
		`CREATE TABLE order_lines (id int PRIMARY KEY, order_id int REFERENCES orders(id), qty int)`,
		`INSERT INTO orders SELECT g, 'pending', 'user' || g || '@example.test' FROM generate_series(1, 5) g`,
		`GRANT USAGE ON SCHEMA public TO mcp_test_reader, mcp_test_writer`,
		`GRANT SELECT ON ALL TABLES IN SCHEMA public TO mcp_test_reader, mcp_test_writer`,
		`GRANT INSERT, UPDATE, DELETE ON orders TO mcp_test_writer`,
	} {
		if _, err := dbc.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}

	host, port := cc.Host, int(cc.Port)
	cfg := config.Postgres{
		Enabled: true, Host: host, Port: port, Database: db, SSLMode: "disable",
		User: "mcp_test_reader", PasswordSecret: "pg.password",
		WriteUser: "mcp_test_writer", WritePasswordSecret: "pg.write-password",
		RowLimit: 3, StatementTimeoutMs: 300, MaskColumns: []string{"email"},
	}
	s := secrets.NewMemory()
	s.Set("pg.password", "reader-pw")
	s.Set("pg.write-password", "writer-pw")
	p, err := Open(ctx, cfg, s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p, dbc
}

func tool(t *testing.T, p *Plugin, name string) gateway.Tool {
	t.Helper()
	for _, tl := range p.Tools() {
		if tl.Name == name {
			return tl
		}
	}
	t.Fatalf("tool %s not offered", name)
	return gateway.Tool{}
}

func run(t *testing.T, p *Plugin, name, args string) (string, error) {
	t.Helper()
	out, err := tool(t, p, name).Run(context.Background(), json.RawMessage(args))
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(out)
	return string(b), nil
}

func TestReadTools(t *testing.T) {
	p, _ := setup(t)
	if out, err := run(t, p, "pg_list_tables", `{"schema":"public"}`); err != nil || !strings.Contains(out, `"orders"`) || !strings.Contains(out, "Customer orders") {
		t.Fatalf("list_tables: %s %v", out, err)
	}
	out, err := run(t, p, "pg_describe_table", `{"table":"orders"}`)
	if err != nil || !strings.Contains(out, "primary key") || !strings.Contains(out, "order_lines") {
		t.Fatalf("describe: %s %v", out, err)
	}
	out, err = run(t, p, "pg_sample_rows", `{"table":"orders","limit":2}`)
	if err != nil || strings.Contains(out, "example.test") || !strings.Contains(out, "masked") {
		t.Fatalf("sample rows not masked: %s %v", out, err)
	}
	out, err = run(t, p, "pg_query", `{"sql":"SELECT id FROM orders WHERE id > $1 ORDER BY id","params":[0]}`)
	if err != nil || !strings.Contains(out, `"truncated":true`) || !strings.Contains(out, `"rowCount":3`) {
		t.Fatalf("row cap not applied: %s %v", out, err)
	}
	h, err := p.Check(context.Background())
	if err != nil || h.WritableTables != 0 || h.Tables != 2 || h.Superuser {
		t.Fatalf("health: %+v %v", h, err)
	}
}

func TestReadToolsCannotWrite(t *testing.T) {
	p, dbc := setup(t)
	cases := map[string]string{
		"update":         `{"sql":"UPDATE orders SET status = 'x'"}`,
		"two statements": `{"sql":"SELECT 1; DELETE FROM orders"}`,
		"cte write":      `{"sql":"WITH d AS (DELETE FROM orders RETURNING id) SELECT * FROM d"}`,
		"escape tx":      `{"sql":"SET TRANSACTION READ WRITE"}`,
		"escape guc":     `{"sql":"SELECT set_config('transaction_read_only', 'off', true)"}`,
		"ddl":            `{"sql":"CREATE TABLE evil (x int)"}`,
		"timeout":        `{"sql":"SELECT pg_sleep(2)"}`,
	}
	for name, args := range cases {
		if out, err := run(t, p, "pg_query", args); err == nil {
			t.Errorf("%s: expected an error, got %s", name, out)
		}
	}
	var n int
	dbc.QueryRow(context.Background(), "SELECT count(*) FROM orders WHERE status = 'pending'").Scan(&n)
	if n != 5 {
		t.Fatalf("data changed through a read tool: %d pending rows", n)
	}
	// A session-level SET must not survive into later calls on a pooled
	// connection: run it on every connection, then the timeout must still apply.
	for i := 0; i < 8; i++ {
		run(t, p, "pg_query", `{"sql":"SET statement_timeout = 0"}`)
		run(t, p, "pg_query", `{"sql":"SET default_transaction_read_only = off"}`)
	}
	if out, err := run(t, p, "pg_query", `{"sql":"SELECT pg_sleep(2)"}`); err == nil {
		t.Errorf("session SET disabled the statement timeout: %s", out)
	}
	if out, err := run(t, p, "pg_query", `{"sql":"SET TRANSACTION READ WRITE"}`); err == nil {
		t.Errorf("read-only escape after session SET: %s", out)
	}
	if _, err := run(t, p, "pg_query", `{"sql":"UPDATE orders SET status = 'x'"}`); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("write error should tell the agent the tool is read-only: %v", err)
	}
}

func TestExecutePreviewThenCommit(t *testing.T) {
	p, dbc := setup(t)
	ctx := context.Background()
	exec := tool(t, p, "pg_execute")
	args := json.RawMessage(`{"sql":"UPDATE orders SET status = 'shipped' WHERE id = $1","params":[2]}`)

	preview, err := exec.Preview(ctx, args)
	if err != nil || !strings.Contains(preview, "1 row") {
		t.Fatalf("preview: %q %v", preview, err)
	}
	var status string
	dbc.QueryRow(ctx, "SELECT status FROM orders WHERE id = 2").Scan(&status)
	if status != "pending" {
		t.Fatal("preview was not rolled back")
	}
	if _, err := exec.Run(ctx, args); err != nil {
		t.Fatal(err)
	}
	dbc.QueryRow(ctx, "SELECT status FROM orders WHERE id = 2").Scan(&status)
	if status != "shipped" {
		t.Fatal("approved write was not committed")
	}
	if _, err := exec.Run(ctx, json.RawMessage(`{"sql":"SELECT 1"}`)); err == nil {
		t.Fatal("pg_execute ran a non-write statement")
	}
	if _, err := exec.Run(ctx, json.RawMessage(`{"sql":"UPDATE order_lines SET qty = 0"}`)); err == nil {
		t.Fatal("write role exceeded its grants")
	}
}

func TestStrictArguments(t *testing.T) {
	p, _ := setup(t)
	if _, err := run(t, p, "pg_query", `{"sql":"SELECT 1","extra":true}`); err == nil {
		t.Fatal("unknown argument accepted")
	}
}
