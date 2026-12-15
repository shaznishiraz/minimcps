// Package gql is the GraphQL mini MCP ("the switchboard").
//
// It reads the API's schema by introspection, helps the agent understand and
// build operations, and executes them. Queries run directly; mutations go
// through gql_mutate, which the gateway puts behind a human approval. The
// operation type is decided from the document itself (see Operations), so a
// mutation can never be sent through the query tool.
package gql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/gateway"
	"github.com/shaznishiraz/minimcps/internal/httpx"
	"github.com/shaznishiraz/minimcps/internal/policy"
	"github.com/shaznishiraz/minimcps/internal/secrets"
)

const (
	schemaTTL = 5 * time.Minute
	// Introspection of a large API is often several MB, far above a normal
	// response, so it gets its own fixed ceiling.
	introspectionLimit = 32 << 20
)

// Plugin is the GraphQL plugin.
type Plugin struct {
	cfg    config.GraphQL
	header string // auth header value from the keychain; never logged
	client *http.Client

	mu      sync.Mutex
	schema  *Schema
	fetched time.Time
}

// Open prepares the plugin. It does not contact the API until a tool runs.
// client may be nil (tests pass their own).
func Open(cfg config.GraphQL, s secrets.Store, client *http.Client) (*Plugin, error) {
	p := &Plugin{cfg: cfg, client: client}
	if p.client == nil {
		p.client = httpx.NewClient(time.Duration(cfg.TimeoutMs)*time.Millisecond, cfg.AllowSelfSigned)
	}
	if cfg.HeaderSecret != "" {
		v, err := s.Get(cfg.HeaderSecret)
		if err != nil {
			return nil, err
		}
		p.header = v
	}
	return p, nil
}

func (p *Plugin) Name() string { return "graphql" }
func (p *Plugin) Close()       {}

// response is a GraphQL response envelope.
type response struct {
	Data       json.RawMessage `json:"data"`
	Errors     json.RawMessage `json:"errors,omitempty"`
	Extensions json.RawMessage `json:"extensions,omitempty"`
}

func (p *Plugin) post(ctx context.Context, query string, variables json.RawMessage, operationName string, limit int) (int, *response, error) {
	body := map[string]any{"query": query}
	if len(variables) > 0 && string(variables) != "null" {
		body["variables"] = variables
	}
	if operationName != "" {
		body["operationName"] = operationName
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/graphql-response+json, application/json")
	req.Header.Set("User-Agent", "minimcps/"+gateway.Version)
	if p.header != "" {
		req.Header.Set(p.cfg.HeaderName, p.header)
	}
	res, err := p.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("could not reach %s: %w", p.cfg.Endpoint, err)
	}
	defer res.Body.Close()
	buf, err := httpx.ReadLimited(res.Body, limit)
	if err != nil {
		return res.StatusCode, nil, fmt.Errorf("%w; select fewer fields or add paging arguments", err)
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return res.StatusCode, nil, fmt.Errorf("endpoint redirected (HTTP %d); set the final URL in minimcps.json", res.StatusCode)
	}
	var out response
	if err := json.Unmarshal(buf, &out); err != nil {
		return res.StatusCode, nil, fmt.Errorf("HTTP %d and the body is not GraphQL JSON: %s", res.StatusCode, firstLine(string(buf), 200))
	}
	return res.StatusCode, &out, nil
}

// Schema returns the cached schema, introspecting if needed.
func (p *Plugin) Schema(ctx context.Context, force bool) (*Schema, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !force && p.schema != nil && time.Since(p.fetched) < schemaTTL {
		return p.schema, nil
	}
	status, res, err := p.post(ctx, introspectionQuery, nil, "", introspectionLimit)
	if err != nil {
		return nil, err
	}
	var data struct {
		Schema *Schema `json:"__schema"`
	}
	if len(res.Data) > 0 {
		_ = json.Unmarshal(res.Data, &data)
	}
	if data.Schema == nil {
		msg := fmt.Sprintf("introspection failed (HTTP %d)", status)
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			msg += ": the API rejected the credentials; check headerSecret"
		} else if len(res.Errors) > 0 {
			msg += ": " + firstLine(string(res.Errors), 300) + ". Introspection may be disabled on this API"
		}
		return nil, errors.New(msg)
	}
	data.Schema.index()
	p.schema, p.fetched = data.Schema, time.Now()
	return p.schema, nil
}

// Health summarises the endpoint for `minimcps test`.
type Health struct {
	Queries   int `json:"queries"`
	Mutations int `json:"mutations"`
	Types     int `json:"types"`
}

// Check introspects the API.
func (p *Plugin) Check(ctx context.Context) (Health, error) {
	s, err := p.Schema(ctx, true)
	if err != nil {
		return Health{}, err
	}
	h := Health{Types: len(s.Types)}
	if q := s.Root("query"); q != nil {
		h.Queries = len(q.Fields)
	}
	if m := s.Root("mutation"); m != nil {
		h.Mutations = len(m.Fields)
	}
	return h, nil
}

// Tools lists what the agent can call.
func (p *Plugin) Tools() []gateway.Tool {
	opSchema := json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"GraphQL document"},"variables":{"type":"object"},"operationName":{"type":"string"}},"required":["query"],"additionalProperties":false}`)
	return []gateway.Tool{
		{
			Name:        "gql_schema_overview",
			Description: "List every query and mutation the API offers, with arguments and return types. Start here.",
			Kind:        policy.Read,
			Run:         p.overview,
		},
		{
			Name:        "gql_describe_operation",
			Description: "Describe one query or mutation: arguments (with input types expanded one level), return type, description and deprecation.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"},"kind":{"type":"string","enum":["query","mutation"]}},"required":["name"],"additionalProperties":false}`),
			Run:         p.describeOperation,
		},
		{
			Name:        "gql_describe_type",
			Description: "Describe a type: fields, input fields, enum values, interfaces and possible types.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":false}`),
			Run:         p.describeType,
		},
		{
			Name: "gql_build_request",
			Description: "Generate a ready-to-run document and a variables template for a query or mutation, selecting scalar fields " +
				"down to the given depth (1–3). Edit the variables, then call gql_execute or gql_mutate.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"},"kind":{"type":"string","enum":["query","mutation"]},"depth":{"type":"integer","minimum":1,"maximum":3,"default":2}},"required":["name"],"additionalProperties":false}`),
			Run:         p.buildRequest,
		},
		{
			Name:        "gql_execute",
			Description: "Run a GraphQL query (not a mutation) against the API and return data and errors.",
			Kind:        policy.Read,
			InputSchema: opSchema,
			Run:         func(ctx context.Context, args json.RawMessage) (any, error) { return p.execute(ctx, args, "query") },
		},
		{
			Name: "gql_mutate",
			Description: "Run a GraphQL mutation. The user must approve it first and sees the document and variables. " +
				"There is no dry run: an approved mutation runs for real.",
			Kind:        policy.Write,
			InputSchema: opSchema,
			Preview:     p.previewMutation,
			Run:         func(ctx context.Context, args json.RawMessage) (any, error) { return p.execute(ctx, args, "mutation") },
		},
		{
			Name:        "gql_refresh_schema",
			Description: "Re-read the schema now, for example after you changed and restarted the API.",
			Kind:        policy.Read,
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if err := decode(args, &struct{}{}); err != nil {
					return nil, err
				}
				return p.Check(ctx)
			},
		},
	}
}

type opSummary struct {
	Name        string `json:"name"`
	Signature   string `json:"signature"`
	Returns     string `json:"returns"`
	Description string `json:"description,omitempty"`
	Deprecated  bool   `json:"deprecated,omitempty"`
}

func summarize(t *FullType) []opSummary {
	if t == nil {
		return []opSummary{}
	}
	out := make([]opSummary, 0, len(t.Fields))
	for _, f := range t.Fields {
		out = append(out, opSummary{Name: f.Name, Signature: f.Name + argList(f.Args), Returns: f.Type.String(),
			Description: firstLine(f.Description, 120), Deprecated: f.IsDeprecated})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (p *Plugin) overview(ctx context.Context, args json.RawMessage) (any, error) {
	if err := decode(args, &struct{}{}); err != nil {
		return nil, err
	}
	s, err := p.Schema(ctx, false)
	if err != nil {
		return nil, err
	}
	q, m := summarize(s.Root("query")), summarize(s.Root("mutation"))
	return map[string]any{"endpoint": p.cfg.Endpoint, "queries": q, "mutations": m,
		"counts": map[string]int{"queries": len(q), "mutations": len(m), "types": len(s.Types)}}, nil
}

// findOp looks up a root field by name, in kind if given, else query then mutation.
func (p *Plugin) findOp(s *Schema, name, kind string) (*Field, string, error) {
	kinds := []string{"query", "mutation"}
	if kind != "" {
		kinds = []string{kind}
	}
	var names []string
	for _, k := range kinds {
		root := s.Root(k)
		if root == nil {
			continue
		}
		for i := range root.Fields {
			if root.Fields[i].Name == name {
				return &root.Fields[i], k, nil
			}
			names = append(names, root.Fields[i].Name)
		}
	}
	msg := fmt.Sprintf("no %s named %q", strings.Join(kinds, " or "), name)
	if sug := suggest(names, name); len(sug) > 0 {
		msg += "; did you mean: " + strings.Join(sug, ", ")
	}
	return nil, "", errors.New(msg)
}

type argView struct {
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Required    bool      `json:"required"`
	Default     string    `json:"default,omitempty"`
	Description string    `json:"description,omitempty"`
	Fields      []argView `json:"fields,omitempty"`
}

func (p *Plugin) describeOperation(ctx context.Context, args json.RawMessage) (any, error) {
	var in struct{ Name, Kind string }
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	s, err := p.Schema(ctx, false)
	if err != nil {
		return nil, err
	}
	f, kind, err := p.findOp(s, in.Name, in.Kind)
	if err != nil {
		return nil, err
	}
	var av []argView
	for _, a := range f.Args {
		v := inputView(a)
		if it := s.Type(a.Type.Named()); it != nil && it.Kind == "INPUT_OBJECT" {
			for _, inner := range it.InputFields {
				v.Fields = append(v.Fields, inputView(inner))
			}
		}
		av = append(av, v)
	}
	out := map[string]any{"kind": kind, "name": f.Name, "returns": f.Type.String(), "args": av, "description": f.Description}
	if f.IsDeprecated {
		out["deprecated"] = f.DeprecationReason
	}
	if rt := s.Type(f.Type.Named()); rt != nil {
		out["returnKind"] = rt.Kind
	}
	return out, nil
}

func inputView(a InputValue) argView {
	v := argView{Name: a.Name, Type: a.Type.String(), Required: a.Type.Required() && a.DefaultValue == nil, Description: firstLine(a.Description, 160)}
	if a.DefaultValue != nil {
		v.Default = *a.DefaultValue
	}
	return v
}

func (p *Plugin) describeType(ctx context.Context, args json.RawMessage) (any, error) {
	var in struct{ Name string }
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	s, err := p.Schema(ctx, false)
	if err != nil {
		return nil, err
	}
	t := s.Type(in.Name)
	if t == nil {
		names := make([]string, 0, len(s.Types))
		for _, x := range s.Types {
			if !strings.HasPrefix(x.Name, "__") {
				names = append(names, x.Name)
			}
		}
		msg := fmt.Sprintf("no type named %q", in.Name)
		if sug := suggest(names, in.Name); len(sug) > 0 {
			msg += "; did you mean: " + strings.Join(sug, ", ")
		}
		return nil, errors.New(msg)
	}
	out := map[string]any{"kind": t.Kind, "name": t.Name, "description": t.Description}
	if len(t.Fields) > 0 {
		var fs []map[string]any
		for _, f := range t.Fields {
			m := map[string]any{"name": f.Name, "type": f.Type.String()}
			if len(f.Args) > 0 {
				m["args"] = argList(f.Args)
			}
			if f.Description != "" {
				m["description"] = firstLine(f.Description, 160)
			}
			if f.IsDeprecated {
				m["deprecated"] = f.DeprecationReason
			}
			fs = append(fs, m)
		}
		out["fields"] = fs
	}
	if len(t.InputFields) > 0 {
		var fs []argView
		for _, f := range t.InputFields {
			fs = append(fs, inputView(f))
		}
		out["inputFields"] = fs
	}
	if len(t.EnumValues) > 0 {
		var vs []string
		for _, v := range t.EnumValues {
			vs = append(vs, v.Name)
		}
		out["enumValues"] = vs
	}
	for key, refs := range map[string][]TypeRef{"interfaces": t.Interfaces, "possibleTypes": t.PossibleTypes} {
		if len(refs) > 0 {
			var ns []string
			for _, r := range refs {
				ns = append(ns, r.Named())
			}
			out[key] = ns
		}
	}
	return out, nil
}

func (p *Plugin) buildRequest(ctx context.Context, args json.RawMessage) (any, error) {
	var in struct {
		Name, Kind string
		Depth      int
	}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.Depth < 1 || in.Depth > 3 {
		in.Depth = 2
	}
	s, err := p.Schema(ctx, false)
	if err != nil {
		return nil, err
	}
	f, kind, err := p.findOp(s, in.Name, in.Kind)
	if err != nil {
		return nil, err
	}
	b := &builder{s: s, maxDepth: in.Depth}
	opName := strings.ToUpper(f.Name[:1]) + f.Name[1:]
	var decls, passes []string
	vars := map[string]any{}
	for _, a := range f.Args {
		decls = append(decls, "$"+a.Name+": "+a.Type.String())
		passes = append(passes, a.Name+": $"+a.Name)
		vars[a.Name] = b.placeholder(a.Type, 0)
	}
	var doc strings.Builder
	doc.WriteString(kind + " " + opName)
	if len(decls) > 0 {
		doc.WriteString("(" + strings.Join(decls, ", ") + ")")
	}
	doc.WriteString(" {\n  " + f.Name)
	if len(passes) > 0 {
		doc.WriteString("(" + strings.Join(passes, ", ") + ")")
	}
	doc.WriteString(b.selection(f.Type.Named(), 1, "  "))
	doc.WriteString("\n}")
	next := "gql_execute"
	if kind == "mutation" {
		next = "gql_mutate"
	}
	return map[string]any{"kind": kind, "operationName": opName, "query": doc.String(), "variables": vars, "runWith": next}, nil
}

type opArgs struct {
	Query         string          `json:"query"`
	Variables     json.RawMessage `json:"variables"`
	OperationName string          `json:"operationName"`
}

func (p *Plugin) parseOp(args json.RawMessage, want string) (opArgs, Operation, error) {
	var in opArgs
	if err := decode(args, &in); err != nil {
		return in, Operation{}, err
	}
	if v := bytes.TrimSpace(in.Variables); len(v) > 0 && v[0] != '{' && string(v) != "null" {
		return in, Operation{}, errors.New("variables must be a JSON object")
	}
	op, err := Selected(in.Query, in.OperationName)
	if err != nil {
		return in, op, err
	}
	if op.Type != want {
		switch op.Type {
		case "mutation":
			return in, op, errors.New("this document is a mutation; use gql_mutate (the user must approve it)")
		case "subscription":
			return in, op, errors.New("subscriptions are not supported")
		default:
			return in, op, errors.New("this document is a query; use gql_execute")
		}
	}
	return in, op, nil
}

func (p *Plugin) execute(ctx context.Context, args json.RawMessage, want string) (any, error) {
	in, _, err := p.parseOp(args, want)
	if err != nil {
		return nil, err
	}
	status, res, err := p.post(ctx, in.Query, in.Variables, in.OperationName, p.cfg.MaxResponseBytes)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"httpStatus": status}
	if len(res.Data) > 0 && string(res.Data) != "null" {
		out["data"] = res.Data
	} else {
		out["data"] = nil
	}
	if len(res.Errors) > 0 {
		out["errors"] = res.Errors
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		out["hint"] = "the API rejected the credentials; the user may need to refresh the token (minimcps secret set " + p.cfg.HeaderSecret + ")"
	}
	return out, nil
}

func (p *Plugin) previewMutation(_ context.Context, args json.RawMessage) (string, error) {
	in, op, err := p.parseOp(args, "mutation")
	if err != nil {
		return "", err
	}
	name := op.Name
	if name == "" {
		name = "(anonymous)"
	}
	vars := "none"
	if v := bytes.TrimSpace(in.Variables); len(v) > 0 && string(v) != "null" {
		vars = firstLine(string(v), 300)
	}
	return fmt.Sprintf("mutation %s · variables: %s · no dry run: approving runs it for real against %s", name, vars, p.cfg.Endpoint), nil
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
