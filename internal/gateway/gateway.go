// Package gateway exposes plugin tools over MCP and puts every call through
// policy, approval and audit.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/shaznishiraz/minimcps/internal/approvals"
	"github.com/shaznishiraz/minimcps/internal/audit"
	"github.com/shaznishiraz/minimcps/internal/policy"
)

// Version is set at build time.
var Version = "0.1.0-dev"

// Tool is one capability a plugin offers.
type Tool struct {
	Name        string
	Description string
	Kind        policy.Kind
	InputSchema json.RawMessage
	// Run does the work. args is the raw JSON the agent sent.
	Run func(ctx context.Context, args json.RawMessage) (any, error)
	// Preview, if set, runs before asking a human and its text is shown in
	// the approval request (e.g. a rolled-back dry run).
	Preview func(ctx context.Context, args json.RawMessage) (string, error)
}

// Plugin is a mini MCP compiled into the binary.
type Plugin interface {
	Name() string
	Tools() []Tool
	Close()
}

// AuditLog is the part of audit.Log the gateway needs.
type AuditLog interface{ Append(audit.Event) error }

// Asker is the part of approvals.Queue the gateway needs.
type Asker interface {
	Ask(ctx context.Context, r approvals.Request, timeout time.Duration) (approvals.Outcome, approvals.Decision, error)
}

// Gateway wires plugins into one MCP server.
type Gateway struct {
	Server  *mcp.Server
	policy  *policy.Engine
	asker   Asker
	audit   AuditLog
	timeout time.Duration
	maxOut  int
}

// New builds a gateway serving the given plugins.
func New(pol *policy.Engine, asker Asker, log AuditLog, approvalTimeout time.Duration, plugins ...Plugin) *Gateway {
	g := &Gateway{
		Server: mcp.NewServer(&mcp.Implementation{Name: "minimcps", Title: "MiniMCPs", Version: Version}, &mcp.ServerOptions{
			Instructions: "Tools from MiniMCPs. Calls that change data may pause until the user approves them in MiniMCPs. " +
				"If a call is denied, read the reason and change your approach instead of retrying the same call.",
		}),
		policy: pol, asker: asker, audit: log, timeout: approvalTimeout, maxOut: 256 * 1024,
	}
	for _, p := range plugins {
		for _, t := range p.Tools() {
			g.add(t)
		}
	}
	return g
}

func (g *Gateway) add(t Tool) {
	schema := t.InputSchema
	if len(schema) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`)
	}
	ann := &mcp.ToolAnnotations{ReadOnlyHint: t.Kind == policy.Read}
	g.Server.AddTool(&mcp.Tool{Name: t.Name, Description: t.Description, InputSchema: schema, Annotations: ann},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return g.call(ctx, t, agentName(req), req.Params.Arguments), nil
		})
}

// Call runs a tool through policy, approval and audit. Exposed for tests.
func (g *Gateway) call(ctx context.Context, t Tool, agent string, args json.RawMessage) *mcp.CallToolResult {
	start := time.Now()
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	ev := audit.Event{Agent: agent, Tool: t.Name, Args: string(args)}
	decision := g.policy.Decide(t.Name, t.Kind, agent)
	ev.Decision = string(decision)
	finish := func(outcome string, err error) error {
		ev.Outcome, ev.DurationMs = outcome, time.Since(start).Milliseconds()
		if err != nil {
			ev.Error = err.Error()
		}
		return g.audit.Append(ev)
	}

	switch decision {
	case policy.Block:
		finish("blocked", nil)
		return errResult(fmt.Sprintf("%s is blocked by this project's MiniMCPs policy. Do not retry; ask the user if you need it.", t.Name))
	case policy.Ask:
		var preview string
		if t.Preview != nil {
			p, err := t.Preview(ctx, args)
			if err != nil {
				finish("error", err)
				return errResult("could not prepare this call for approval: " + err.Error())
			}
			preview = p
		}
		outcome, d, err := g.asker.Ask(ctx, approvals.Request{Agent: agent, Tool: t.Name, Args: string(args), Preview: preview}, g.timeout)
		ev.ApprovalID = d.ID
		switch {
		case err != nil && !errors.Is(err, context.Canceled):
			finish("error", err)
			return errResult("approval failed: " + err.Error())
		case outcome == approvals.Denied:
			finish("denied", nil)
			msg := "The user denied this call."
			if d.Reason != "" {
				msg += " Reason: " + d.Reason
			}
			return errResult(msg + " Change your approach; do not repeat the same call.")
		case outcome != approvals.Approved:
			finish("timeout", nil)
			return errResult("No approval arrived in time. Tell the user this call is waiting in MiniMCPs (run: minimcps ui), then retry once they are ready.")
		}
	}

	if t.Kind != policy.Read {
		// Record intent before changing anything: no audit, no write.
		intent := ev
		intent.Outcome, intent.DurationMs = "started", time.Since(start).Milliseconds()
		if err := g.audit.Append(intent); err != nil {
			return errResult("MiniMCPs could not write its audit log, so it refused to run this call: " + err.Error())
		}
	}
	out, err := t.Run(ctx, args)
	if err != nil {
		finish("error", err)
		return errResult(err.Error())
	}
	raw, err := json.Marshal(out)
	if err != nil {
		finish("error", err)
		return errResult("could not encode result")
	}
	if len(raw) > g.maxOut {
		finish("error", errors.New("result too large"))
		return errResult(fmt.Sprintf("result is %d bytes, over the %d byte limit; narrow the query (fewer columns, a WHERE clause or LIMIT)", len(raw), g.maxOut))
	}
	if err := finish("ok", nil); err != nil {
		return errResult("MiniMCPs could not write its audit log, so the result was withheld: " + err.Error())
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}}
}

func errResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

func agentName(req *mcp.CallToolRequest) string {
	if ci := req.ClientInfo(); ci != nil && ci.Name != "" {
		return ci.Name
	}
	return "unknown"
}
