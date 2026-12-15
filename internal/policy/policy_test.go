package policy

import (
	"testing"

	"github.com/shaznishiraz/minimcps/internal/config"
)

func TestDecide(t *testing.T) {
	rules := []config.Rule{
		{Tool: "pg_execute", Agent: "codex", Decision: "block"},
		{Tool: "pg_sample_*", Decision: "ask"},
	}
	cases := []struct {
		mode  string
		tool  string
		kind  Kind
		agent string
		want  Decision
	}{
		{config.ModeWritesWait, "pg_query", Read, "claude-code", Auto},
		{config.ModeWritesWait, "pg_execute", Write, "claude-code", Ask},
		{config.ModeWritesWait, "pg_execute", Write, "codex", Block},
		{config.ModeWritesWait, "pg_sample_rows", Read, "any", Ask},
		{config.ModeStrict, "pg_query", Read, "claude-code", Ask},
		{config.ModeTrustReads, "pg_execute", Write, "claude-code", Auto},
		{config.ModeTrustReads, "pg_drop", Admin, "claude-code", Block},
	}
	for _, c := range cases {
		e := New(config.Policy{Mode: c.mode, Rules: rules})
		if got := e.Decide(c.tool, c.kind, c.agent); got != c.want {
			t.Errorf("%s %s %s by %s: got %s, want %s", c.mode, c.tool, c.kind, c.agent, got, c.want)
		}
	}
}
