package config

import (
	"strings"
	"testing"
)

func TestParseValidFillsDefaults(t *testing.T) {
	c, err := Parse([]byte(`{"version":1,"project":"x","policy":{},"plugins":{"postgres":{"enabled":true,"host":"localhost","database":"app_dev","user":"mcp_reader"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy.Mode != ModeWritesWait || c.Policy.ApprovalTimeoutSeconds != 120 {
		t.Errorf("policy defaults not applied: %+v", c.Policy)
	}
	p := c.Plugins.Postgres
	if p.Port != 5432 || p.SSLMode != "prefer" || p.RowLimit != 500 || p.StatementTimeoutMs != 5000 {
		t.Errorf("postgres defaults not applied: %+v", p)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":   `{"version":1,"polcy":{}}`,
		"bad version":     `{"version":2}`,
		"bad mode":        `{"version":1,"policy":{"mode":"yolo"}}`,
		"bad rule":        `{"version":1,"policy":{"rules":[{"tool":"pg_*","decision":"maybe"}]}}`,
		"dsn injection":   `{"version":1,"plugins":{"postgres":{"enabled":true,"host":"h","database":"db sslmode=disable","user":"u"}}}`,
		"host injection":  `{"version":1,"plugins":{"postgres":{"enabled":true,"host":"h user=postgres","database":"db","user":"u"}}}`,
		"bad secret name": `{"version":1,"plugins":{"postgres":{"enabled":true,"host":"h","database":"db","user":"u","passwordSecret":"../x"}}}`,
		"trailing data":   `{"version":1} {}`,
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestWriteRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	if err := Write(dir, Default("x")); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, Default("x")); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("expected exists error, got %v", err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatalf("written config does not load: %v", err)
	}
}
