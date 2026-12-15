package ado

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/secrets"
)

type fakeADO struct {
	t     *testing.T
	wiql  string
	paths []string
}

func (f *fakeADO) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.paths = append(f.paths, r.Method+" "+r.URL.EscapedPath())
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(":good-pat"))
	if r.Header.Get("Authorization") != want {
		// What Azure DevOps really does with a bad PAT: 203 + an HTML sign-in page.
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNonAuthoritativeInfo)
		io.WriteString(w, "<html>Sign in</html>")
		return
	}
	if r.URL.Query().Get("api-version") == "" {
		f.t.Errorf("missing api-version on %s", r.URL)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	p := r.URL.EscapedPath()
	switch {
	case p == "/contoso/_apis/projects/Orders%20API":
		io.WriteString(w, `{"name":"Orders API"}`)
	case p == "/contoso/Orders%20API/_apis/wit/wiql" && r.Method == "POST":
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		f.wiql = body["query"]
		io.WriteString(w, `{"workItems":[{"id":4821},{"id":4822}]}`)
	case p == "/contoso/Orders%20API/_apis/wit/workitemsbatch" && r.Method == "POST":
		var body struct {
			IDs []int `json:"ids"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		all := map[int]string{
			4821: `{"id":4821,"fields":{"System.Title":"Ship orders in bulk","System.WorkItemType":"User Story","System.State":"Active",
			   "System.AssignedTo":{"displayName":"Dev One"},"Microsoft.VSTS.Scheduling.StoryPoints":5,"System.Tags":"api; orders"}}`,
			4822: `{"id":4822,"fields":{"System.Title":"Fix total rounding","System.WorkItemType":"Bug","System.State":"New"}}`,
		}
		var parts []string
		for _, id := range body.IDs {
			parts = append(parts, all[id])
		}
		io.WriteString(w, `{"value":[`+strings.Join(parts, ",")+`]}`)
	case p == "/contoso/Orders%20API/_apis/wit/workitems/4821":
		if r.URL.Query().Get("$expand") != "relations" {
			f.t.Error("relations not expanded")
		}
		io.WriteString(w, `{"id":4821,"fields":{"System.Title":"Ship orders in bulk","System.WorkItemType":"User Story","System.State":"Active",
		  "System.Description":"<div>Allow <b>bulk</b> shipping.</div><ul><li>Up to 100 orders</li><li>Atomic</li></ul>",
		  "Microsoft.VSTS.Common.AcceptanceCriteria":"<p>Given 3 orders&nbsp;&amp; a carrier</p><p>Then all ship</p>"},
		  "relations":[{"rel":"System.LinkTypes.Hierarchy-Reverse","url":"https://dev.azure.com/contoso/_apis/wit/workItems/4700","attributes":{}},
		   {"rel":"ArtifactLink","url":"vstfs:///Git/PullRequestId/abc","attributes":{"name":"Pull Request"}}],
		  "_links":{"html":{"href":"https://dev.azure.com/contoso/Orders%20API/_workitems/edit/4821"}}}`)
	case p == "/contoso/Orders%20API/_apis/wit/workItems/4821/comments":
		io.WriteString(w, `{"comments":[{"text":"<p>Check the carrier limit</p>","createdBy":{"displayName":"PO"},"createdDate":"2026-12-01T10:00:00Z"}]}`)
	case p == "/contoso/Orders%20API/_apis/wit/workitems/9999":
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"message":"TF401232: Work item 9999 does not exist"}`)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, p)
		w.WriteHeader(http.StatusTeapot)
	}
}

func setup(t *testing.T, pat string) (*Plugin, *fakeADO) {
	t.Helper()
	api := &fakeADO{t: t}
	srv := httptest.NewTLSServer(api)
	t.Cleanup(srv.Close)
	cfg := config.AzureDevOps{Enabled: true, BaseURL: srv.URL, Organization: "contoso", Project: "Orders API"}
	if err := (&config.Config{Version: 1, Plugins: config.Plugins{AzureDevOps: &cfg}}).Validate(); err != nil {
		t.Fatal(err)
	}
	s := secrets.NewMemory()
	s.Set("ado.pat", pat)
	p, err := Open(cfg, s, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return p, api
}

func run(t *testing.T, p *Plugin, name, args string) (string, error) {
	t.Helper()
	for _, tl := range p.Tools() {
		if tl.Name == name {
			out, err := tl.Run(context.Background(), json.RawMessage(args))
			b, _ := json.Marshal(out)
			return string(b), err
		}
	}
	t.Fatalf("no tool %s", name)
	return "", nil
}

func TestMyWorkItems(t *testing.T) {
	p, api := setup(t, "good-pat")
	out, err := run(t, p, "ado_my_work_items", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"count":2`, "Ship orders in bulk", `"effort":5`, `"tags":["api","orders"]`, "Dev One"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
	if !strings.Contains(api.wiql, "@Me") || !strings.Contains(api.wiql, "NOT IN") {
		t.Errorf("wiql: %s", api.wiql)
	}
	if out, _ := run(t, p, "ado_my_work_items", `{"includeClosed":true}`); strings.Contains(api.wiql, "NOT IN") || out == "" {
		t.Errorf("includeClosed ignored: %s", api.wiql)
	}
}

func TestGetWorkItem(t *testing.T) {
	p, _ := setup(t, "good-pat")
	out, err := run(t, p, "ado_get_work_item", `{"id":4821}`)
	if err != nil {
		t.Fatal(err)
	}
	var it Item
	json.Unmarshal([]byte(out), &it)
	if it.Description != "Allow bulk shipping.\n- Up to 100 orders\n- Atomic" {
		t.Errorf("description: %q", it.Description)
	}
	if it.AcceptanceCriteria != "Given 3 orders & a carrier\nThen all ship" {
		t.Errorf("acceptance criteria: %q", it.AcceptanceCriteria)
	}
	if len(it.Links) != 2 || it.Links[0].Kind != "parent" || it.Links[0].ID != 4700 || it.Links[1].Name != "Pull Request" {
		t.Errorf("links: %+v", it.Links)
	}
	if len(it.Comments) != 1 || it.Comments[0].Text != "Check the carrier limit" {
		t.Errorf("comments: %+v", it.Comments)
	}
	if _, err := run(t, p, "ado_get_work_item", `{"id":9999}`); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing item: %v", err)
	}
	if _, err := run(t, p, "ado_get_work_item", `{"id":4821,"fields":"x"}`); err == nil {
		t.Error("unknown argument accepted")
	}
}

func TestCheckAndBadToken(t *testing.T) {
	p, _ := setup(t, "good-pat")
	h, err := p.Check(context.Background())
	if err != nil || h.Project != "Orders API" || h.AssignedToYou != 2 {
		t.Fatalf("check: %+v %v", h, err)
	}
	p, _ = setup(t, "expired-pat")
	if _, err := p.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "rejected the token") {
		t.Fatalf("bad PAT not reported clearly: %v", err)
	}
}

func TestQueryWIQL(t *testing.T) {
	p, api := setup(t, "good-pat")
	out, err := run(t, p, "ado_query_wiql", `{"wiql":"SELECT [System.Id] FROM WorkItems WHERE [System.State] = 'Active'","top":1}`)
	if err != nil || !strings.Contains(out, `"count":1`) {
		t.Fatalf("wiql: %s %v", out, err)
	}
	if !strings.Contains(api.wiql, "'Active'") {
		t.Errorf("wiql not passed through: %s", api.wiql)
	}
}
