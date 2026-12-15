package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/shaznishiraz/minimcps/internal/approvals"
	"github.com/shaznishiraz/minimcps/internal/audit"
	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/policy"
)

type memLog struct {
	mu     sync.Mutex
	events []audit.Event
	fail   bool
}

func (l *memLog) Append(e audit.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return errors.New("disk full")
	}
	l.events = append(l.events, e)
	return nil
}

type fakeAsker struct {
	outcome approvals.Outcome
	asked   []approvals.Request
}

func (a *fakeAsker) Ask(_ context.Context, r approvals.Request, _ time.Duration) (approvals.Outcome, approvals.Decision, error) {
	a.asked = append(a.asked, r)
	return a.outcome, approvals.Decision{ID: "apr_test", Reason: "not now"}, nil
}

type fakePlugin struct{ writes int }

func (p *fakePlugin) Name() string { return "fake" }
func (p *fakePlugin) Close()       {}
func (p *fakePlugin) Tools() []Tool {
	return []Tool{
		{Name: "fake_read", Kind: policy.Read, Run: func(context.Context, json.RawMessage) (any, error) { return map[string]int{"n": 1}, nil }},
		{Name: "fake_write", Kind: policy.Write,
			Preview: func(context.Context, json.RawMessage) (string, error) { return "dry run: 1 row", nil },
			Run:     func(context.Context, json.RawMessage) (any, error) { p.writes++; return "done", nil }},
	}
}

// connect runs the gateway and a client over in-memory MCP transports.
func connect(t *testing.T, mode string, rules []config.Rule, asker *fakeAsker, log *memLog, p *fakePlugin) *mcp.ClientSession {
	t.Helper()
	g := New(policy.New(config.Policy{Mode: mode, Rules: rules}), asker, log, time.Second, p)
	st, ct := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ss, err := g.Server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func TestReadRunsAndIsAudited(t *testing.T) {
	log, asker, p := &memLog{}, &fakeAsker{}, &fakePlugin{}
	cs := connect(t, config.ModeWritesWait, nil, asker, log, p)
	text, isErr := call(t, cs, "fake_read")
	if isErr || text != `{"n":1}` {
		t.Fatalf("got %q err=%v", text, isErr)
	}
	if len(asker.asked) != 0 {
		t.Fatal("read should not ask")
	}
	if len(log.events) != 1 || log.events[0].Outcome != "ok" || log.events[0].Agent != "test-agent" {
		t.Fatalf("audit: %+v", log.events)
	}
}

func TestWriteWaitsForApproval(t *testing.T) {
	log, asker, p := &memLog{}, &fakeAsker{outcome: approvals.Approved}, &fakePlugin{}
	cs := connect(t, config.ModeWritesWait, nil, asker, log, p)
	if _, isErr := call(t, cs, "fake_write"); isErr || p.writes != 1 {
		t.Fatalf("approved write did not run")
	}
	if len(asker.asked) != 1 || asker.asked[0].Preview != "dry run: 1 row" {
		t.Fatalf("approval request: %+v", asker.asked)
	}
	if got := []string{log.events[0].Outcome, log.events[1].Outcome}; got[0] != "started" || got[1] != "ok" {
		t.Fatalf("audit outcomes %v, want [started ok]", got)
	}
}

func TestDeniedWriteDoesNotRun(t *testing.T) {
	log, asker, p := &memLog{}, &fakeAsker{outcome: approvals.Denied}, &fakePlugin{}
	cs := connect(t, config.ModeWritesWait, nil, asker, log, p)
	text, isErr := call(t, cs, "fake_write")
	if !isErr || p.writes != 0 || !strings.Contains(text, "not now") {
		t.Fatalf("got %q err=%v writes=%d", text, isErr, p.writes)
	}
	if log.events[0].Outcome != "denied" {
		t.Fatalf("audit: %+v", log.events)
	}
}

func TestTimeoutDoesNotRun(t *testing.T) {
	log, asker, p := &memLog{}, &fakeAsker{outcome: approvals.TimedOut}, &fakePlugin{}
	cs := connect(t, config.ModeWritesWait, nil, asker, log, p)
	if _, isErr := call(t, cs, "fake_write"); !isErr || p.writes != 0 {
		t.Fatal("timed-out write ran")
	}
}

func TestRuleBlocks(t *testing.T) {
	log, asker, p := &memLog{}, &fakeAsker{outcome: approvals.Approved}, &fakePlugin{}
	cs := connect(t, config.ModeTrustReads, []config.Rule{{Tool: "fake_*", Agent: "test-agent", Decision: "block"}}, asker, log, p)
	if _, isErr := call(t, cs, "fake_read"); !isErr {
		t.Fatal("blocked tool ran")
	}
	if log.events[0].Outcome != "blocked" {
		t.Fatalf("audit: %+v", log.events)
	}
}

func TestNoAuditNoWrite(t *testing.T) {
	log, asker, p := &memLog{fail: true}, &fakeAsker{outcome: approvals.Approved}, &fakePlugin{}
	cs := connect(t, config.ModeWritesWait, nil, asker, log, p)
	if _, isErr := call(t, cs, "fake_write"); !isErr || p.writes != 0 {
		t.Fatal("write ran without an audit record")
	}
	if text, isErr := call(t, cs, "fake_read"); !isErr || strings.Contains(text, `"n"`) {
		t.Fatal("read result returned without an audit record")
	}
}
