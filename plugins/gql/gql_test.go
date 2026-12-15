package gql

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/secrets"
)

func TestOperations(t *testing.T) {
	cases := []struct {
		doc, opName, want string
		wantErr           bool
	}{
		{doc: `{ orders { id } }`, want: "query"},
		{doc: `query Q { a }`, want: "query"},
		{doc: `mutation M($x: In = {a: "mutation"}) { create(x: $x) { id } }`, want: "mutation"},
		{doc: `query { a(note: "mutation { evil }") }`, want: "query"},
		{doc: "# mutation { evil }\nquery { a }", want: "query"},
		{doc: `query { a(note: """mutation { evil }""") }`, want: "query"},
		{doc: `query @live { a }`, want: "query"},
		{doc: `fragment F on Order { id } mutation Ship { ship { ...F } }`, want: "mutation"},
		{doc: `query A { a } mutation B { b }`, opName: "B", want: "mutation"},
		{doc: `query A { a } mutation B { b }`, wantErr: true}, // ambiguous without operationName
		{doc: `query A { a } mutation B { b }`, opName: "C", wantErr: true},
		{doc: `subscription S { s }`, want: "subscription"},
		{doc: `query { a `, wantErr: true},
		{doc: `query { a(s: "unterminated) }`, wantErr: true},
		{doc: `mutation`, wantErr: true},
	}
	for _, c := range cases {
		op, err := Selected(c.doc, c.opName)
		if c.wantErr {
			if err == nil {
				t.Errorf("%q: expected error, got %+v", c.doc, op)
			}
			continue
		}
		if err != nil || op.Type != c.want {
			t.Errorf("%q: got %+v %v, want %s", c.doc, op, err, c.want)
		}
	}
}

// --- fake API ----------------------------------------------------------------

func str(s string) *string            { return &s }
func named(kind, name string) TypeRef { return TypeRef{Kind: kind, Name: str(name)} }
func nn(t TypeRef) TypeRef            { return TypeRef{Kind: "NON_NULL", OfType: &t} }
func list(t TypeRef) TypeRef          { return TypeRef{Kind: "LIST", OfType: &t} }

func testSchema() *Schema {
	id, s, i, f := named("SCALAR", "ID"), named("SCALAR", "String"), named("SCALAR", "Int"), named("SCALAR", "Float")
	order, status := named("OBJECT", "Order"), named("ENUM", "OrderStatus")
	ten := "10"
	return &Schema{
		QueryType: &Named{"Query"}, MutationType: &Named{"Mutation"},
		Types: []FullType{
			{Kind: "OBJECT", Name: "Query", Fields: []Field{
				{Name: "orderById", Description: "One order", Args: []InputValue{{Name: "id", Type: nn(id)}}, Type: order},
				{Name: "orders", Args: []InputValue{{Name: "status", Type: status}, {Name: "first", Type: i, DefaultValue: &ten}}, Type: nn(list(nn(order)))},
			}},
			{Kind: "OBJECT", Name: "Mutation", Fields: []Field{
				{Name: "createOrder", Args: []InputValue{{Name: "input", Type: nn(named("INPUT_OBJECT", "CreateOrderInput"))}}, Type: nn(order)},
			}},
			{Kind: "OBJECT", Name: "Order", Fields: []Field{
				{Name: "id", Type: nn(id)}, {Name: "status", Type: nn(status)}, {Name: "total", Type: f},
				{Name: "customer", Type: named("OBJECT", "Customer")},
				{Name: "legacyRef", Type: s, IsDeprecated: true, DeprecationReason: "use id"},
			}},
			{Kind: "OBJECT", Name: "Customer", Fields: []Field{{Name: "id", Type: nn(id)}, {Name: "email", Type: s}}},
			{Kind: "ENUM", Name: "OrderStatus", EnumValues: []EnumValue{{Name: "PENDING"}, {Name: "SHIPPED"}}},
			{Kind: "INPUT_OBJECT", Name: "CreateOrderInput", InputFields: []InputValue{
				{Name: "customerId", Type: nn(id)}, {Name: "status", Type: nn(status)}, {Name: "note", Type: s},
			}},
			{Kind: "SCALAR", Name: "ID"}, {Kind: "SCALAR", Name: "String"}, {Kind: "SCALAR", Name: "Int"}, {Kind: "SCALAR", Name: "Float"},
		},
	}
}

type fakeAPI struct {
	mu       sync.Mutex
	lastBody map[string]any
	calls    int
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/redirect":
		http.Redirect(w, r, "https://evil.test/graphql", http.StatusFound)
		return
	case "/huge":
		w.Write([]byte(`{"data":{"x":"` + strings.Repeat("a", 4096) + `"}}`))
		return
	}
	if r.Header.Get("Authorization") != "Bearer dev-token" {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"errors":[{"message":"not authorized"}]}`))
		return
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.calls++
	f.lastBody = body
	f.mu.Unlock()
	if strings.Contains(body["query"].(string), "__schema") {
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"__schema": testSchema()}})
		return
	}
	w.Write([]byte(`{"data":{"orderById":{"id":"1","status":"PENDING"}}}`))
}

func setup(t *testing.T, path string) (*Plugin, *fakeAPI) {
	t.Helper()
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	cfg := config.GraphQL{Enabled: true, Endpoint: srv.URL + path, HeaderSecret: "gql.header"}
	if err := (&config.Config{Version: 1, Plugins: config.Plugins{GraphQL: &cfg}}).Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.MaxResponseBytes = 2048
	store := secrets.NewMemory()
	store.Set("gql.header", "Bearer dev-token")
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p, err := Open(cfg, store, client)
	if err != nil {
		t.Fatal(err)
	}
	return p, api
}

func run(t *testing.T, p *Plugin, name, args string) (map[string]any, error) {
	t.Helper()
	for _, tl := range p.Tools() {
		if tl.Name == name {
			out, err := tl.Run(context.Background(), json.RawMessage(args))
			if err != nil {
				return nil, err
			}
			raw, _ := json.Marshal(out)
			var m map[string]any
			json.Unmarshal(raw, &m)
			return m, nil
		}
	}
	t.Fatalf("no tool %s", name)
	return nil, nil
}

func TestSchemaTools(t *testing.T) {
	p, _ := setup(t, "/graphql")
	ov, err := run(t, p, "gql_schema_overview", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	counts := ov["counts"].(map[string]any)
	if counts["queries"].(float64) != 2 || counts["mutations"].(float64) != 1 {
		t.Fatalf("counts: %v", counts)
	}
	op, err := run(t, p, "gql_describe_operation", `{"name":"createOrder"}`)
	if err != nil || op["kind"] != "mutation" || !strings.Contains(mustJSON(op), "customerId") {
		t.Fatalf("describe op: %v %v", op, err)
	}
	if _, err := run(t, p, "gql_describe_operation", `{"name":"order"}`); err == nil || !strings.Contains(err.Error(), "orderById") {
		t.Fatalf("expected a suggestion, got %v", err)
	}
	ty, err := run(t, p, "gql_describe_type", `{"name":"OrderStatus"}`)
	if err != nil || !strings.Contains(mustJSON(ty), "SHIPPED") {
		t.Fatalf("describe type: %v %v", ty, err)
	}
}

func TestBuildRequestProducesRunnableDocuments(t *testing.T) {
	p, _ := setup(t, "/graphql")
	q, err := run(t, p, "gql_build_request", `{"name":"orderById"}`)
	if err != nil {
		t.Fatal(err)
	}
	doc := q["query"].(string)
	for _, want := range []string{"query OrderById($id: ID!)", "orderById(id: $id)", "customer {", "email"} {
		if !strings.Contains(doc, want) {
			t.Errorf("query document missing %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "legacyRef") {
		t.Error("deprecated field selected")
	}
	if op, err := Selected(doc, ""); err != nil || op.Type != "query" {
		t.Errorf("generated query does not classify: %v %v", op, err)
	}
	m, err := run(t, p, "gql_build_request", `{"name":"createOrder","depth":1}`)
	if err != nil || m["runWith"] != "gql_mutate" {
		t.Fatalf("mutation build: %v %v", m, err)
	}
	vars := mustJSON(m["variables"])
	if !strings.Contains(vars, `"customerId":""`) || !strings.Contains(vars, `"status":"PENDING"`) || strings.Contains(vars, "note") {
		t.Errorf("variables template: %s", vars)
	}
	if strings.Contains(m["query"].(string), "customer {") {
		t.Error("depth 1 should not select nested objects")
	}
}

func TestExecuteAndMutateAreSeparated(t *testing.T) {
	p, api := setup(t, "/graphql")
	out, err := run(t, p, "gql_execute", `{"query":"query Q($id: ID!) { orderById(id: $id) { id status } }","variables":{"id":"1"}}`)
	if err != nil || out["httpStatus"].(float64) != 200 || !strings.Contains(mustJSON(out["data"]), "PENDING") {
		t.Fatalf("execute: %v %v", out, err)
	}
	if api.lastBody["variables"].(map[string]any)["id"] != "1" {
		t.Fatalf("variables not sent: %v", api.lastBody)
	}
	before := api.calls
	for _, args := range []string{
		`{"query":"mutation { createOrder(input: {}) { id } }"}`,
		`{"query":"query A { a } mutation B { b }","operationName":"B"}`,
		`{"query":"subscription { s }"}`,
	} {
		if _, err := run(t, p, "gql_execute", args); err == nil {
			t.Errorf("gql_execute accepted %s", args)
		}
	}
	if _, err := run(t, p, "gql_mutate", `{"query":"{ orders { id } }"}`); err == nil {
		t.Error("gql_mutate accepted a query")
	}
	if _, err := run(t, p, "gql_execute", `{"query":"{ a }","variables":[1]}`); err == nil {
		t.Error("non-object variables accepted")
	}
	if api.calls != before {
		t.Fatal("a rejected document was sent to the API")
	}
	var preview string
	for _, tl := range p.Tools() {
		if tl.Name == "gql_mutate" {
			preview, err = tl.Preview(context.Background(), json.RawMessage(`{"query":"mutation Create($i: CreateOrderInput!) { createOrder(input: $i) { id } }","variables":{"i":{"customerId":"7"}}}`))
		}
	}
	if err != nil || !strings.Contains(preview, "Create") || !strings.Contains(preview, "no dry run") {
		t.Fatalf("preview: %q %v", preview, err)
	}
}

func TestTransportSafety(t *testing.T) {
	p, _ := setup(t, "/redirect")
	if _, err := run(t, p, "gql_execute", `{"query":"{ a }"}`); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect followed or not reported: %v", err)
	}
	p, _ = setup(t, "/huge")
	if _, err := run(t, p, "gql_execute", `{"query":"{ a }"}`); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized response accepted: %v", err)
	}
	p, _ = setup(t, "/graphql")
	p.header = "Bearer wrong"
	if _, err := p.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("bad credentials not reported: %v", err)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
