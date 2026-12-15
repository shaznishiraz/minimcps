// Package ado is the Azure DevOps mini MCP ("the foreman"). It only reads:
// work items, their comments and links, and WIQL query results. Use a
// personal access token with the Work Items (Read) scope only.
package ado

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/gateway"
	"github.com/shaznishiraz/minimcps/internal/httpx"
	"github.com/shaznishiraz/minimcps/internal/policy"
	"github.com/shaznishiraz/minimcps/internal/secrets"
)

const (
	apiVersion      = "7.1"
	commentsVersion = "7.1-preview.4"
	maxBody         = 4 << 20
	maxText         = 8000
)

// Plugin is the Azure DevOps plugin.
type Plugin struct {
	cfg    config.AzureDevOps
	auth   string // "Basic …" built from the PAT; never logged
	client *http.Client
}

// Open prepares the plugin. It does not contact Azure DevOps until a tool
// runs. client may be nil (tests pass their own).
func Open(cfg config.AzureDevOps, s secrets.Store, client *http.Client) (*Plugin, error) {
	pat, err := s.Get(cfg.PATSecret)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = httpx.NewClient(20*time.Second, false)
	}
	return &Plugin{cfg: cfg, client: client, auth: "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+pat))}, nil
}

func (p *Plugin) Name() string { return "azure-devops" }
func (p *Plugin) Close()       {}

// call sends one request. path is relative to the organization and must
// already be escaped.
func (p *Plugin) call(ctx context.Context, method, path string, q url.Values, body, out any) error {
	u := p.cfg.BaseURL + "/" + url.PathEscape(p.cfg.Organization) + "/" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", p.auth)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "minimcps/"+gateway.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach Azure DevOps: %w", err)
	}
	defer res.Body.Close()
	raw, err := httpx.ReadLimited(res.Body, maxBody)
	if err != nil {
		return err
	}
	ct := res.Header.Get("Content-Type")
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusNonAuthoritativeInfo ||
		(res.StatusCode >= 300 && res.StatusCode < 400) || (res.StatusCode == 200 && !strings.Contains(ct, "json")):
		// Azure DevOps answers a bad or expired PAT with 203 or a redirect to a sign-in page.
		return fmt.Errorf("Azure DevOps rejected the token (HTTP %d). Create a PAT with Work Items (Read) and run: minimcps secret set %s", res.StatusCode, p.cfg.PATSecret)
	case res.StatusCode == http.StatusForbidden:
		return errors.New("the token lacks permission for this (HTTP 403); it needs the Work Items (Read) scope")
	case res.StatusCode == http.StatusNotFound:
		return errors.New("not found (HTTP 404): check the organization, project and work item id")
	case res.StatusCode >= 400:
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(raw, &e)
		if e.Message == "" {
			e.Message = strings.TrimSpace(string(raw))
			if len(e.Message) > 300 {
				e.Message = e.Message[:300]
			}
		}
		return fmt.Errorf("Azure DevOps HTTP %d: %s", res.StatusCode, e.Message)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("unexpected response from Azure DevOps: %w", err)
	}
	return nil
}

func (p *Plugin) projectPath() string { return url.PathEscape(p.cfg.Project) }

func q(kv ...string) url.Values {
	v := url.Values{"api-version": {apiVersion}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// Health summarises the connection for `minimcps test`.
type Health struct {
	Project       string `json:"project"`
	AssignedToYou int    `json:"openItemsAssignedToYou"`
}

// Check verifies the token, the project, and that WIQL works.
func (p *Plugin) Check(ctx context.Context) (Health, error) {
	var proj struct {
		Name string `json:"name"`
	}
	if err := p.call(ctx, http.MethodGet, "_apis/projects/"+p.projectPath(), q(), nil, &proj); err != nil {
		return Health{}, err
	}
	ids, err := p.wiql(ctx, myItemsWIQL(false), 200)
	if err != nil {
		return Health{}, err
	}
	return Health{Project: proj.Name, AssignedToYou: len(ids)}, nil
}

// Tools lists what the agent can call. All are read-only.
func (p *Plugin) Tools() []gateway.Tool {
	return []gateway.Tool{
		{
			Name:        "ado_my_work_items",
			Description: "List work items assigned to the user in this project, newest change first. Open items only unless includeClosed is true.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"includeClosed":{"type":"boolean","default":false},"top":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false}`),
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var in struct {
					IncludeClosed bool `json:"includeClosed"`
					Top           int  `json:"top"`
				}
				if err := decode(args, &in); err != nil {
					return nil, err
				}
				return p.list(ctx, myItemsWIQL(in.IncludeClosed), in.Top)
			},
		},
		{
			Name: "ado_get_work_item",
			Description: "Read one work item in full: title, type, state, assignee, iteration, description, acceptance criteria, " +
				"repro steps, parent/child/related links, and recent comments. HTML is converted to plain text.",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer","minimum":1},"comments":{"type":"boolean","default":true}},"required":["id"],"additionalProperties":false}`),
			Run:         p.getItem,
		},
		{
			Name: "ado_query_wiql",
			Description: "Run a WIQL query (read-only by nature) and return the matching work items' key fields. " +
				"Example: SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND [System.State] = 'Active'",
			Kind:        policy.Read,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"wiql":{"type":"string"},"top":{"type":"integer","minimum":1,"maximum":200}},"required":["wiql"],"additionalProperties":false}`),
			Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var in struct {
					WIQL string `json:"wiql"`
					Top  int    `json:"top"`
				}
				if err := decode(args, &in); err != nil {
					return nil, err
				}
				if strings.TrimSpace(in.WIQL) == "" {
					return nil, errors.New("wiql is empty")
				}
				return p.list(ctx, in.WIQL, in.Top)
			},
		},
	}
}

func myItemsWIQL(includeClosed bool) string {
	w := "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND [System.AssignedTo] = @Me"
	if !includeClosed {
		w += " AND [System.State] NOT IN ('Closed', 'Done', 'Removed', 'Resolved')"
	}
	return w + " ORDER BY [System.ChangedDate] DESC"
}

func (p *Plugin) wiql(ctx context.Context, wiql string, top int) ([]int, error) {
	var res struct {
		WorkItems []struct {
			ID int `json:"id"`
		} `json:"workItems"`
	}
	err := p.call(ctx, http.MethodPost, p.projectPath()+"/_apis/wit/wiql", q("$top", strconv.Itoa(top)), map[string]string{"query": wiql}, &res)
	if err != nil {
		return nil, err
	}
	ids := make([]int, 0, len(res.WorkItems))
	for _, w := range res.WorkItems {
		ids = append(ids, w.ID)
	}
	return ids, nil
}

// Item is a compact work item.
type Item struct {
	ID                 int       `json:"id"`
	Type               string    `json:"type"`
	Title              string    `json:"title"`
	State              string    `json:"state"`
	AssignedTo         string    `json:"assignedTo,omitempty"`
	Iteration          string    `json:"iteration,omitempty"`
	Area               string    `json:"area,omitempty"`
	Priority           any       `json:"priority,omitempty"`
	Effort             any       `json:"effort,omitempty"`
	Tags               []string  `json:"tags,omitempty"`
	Changed            string    `json:"changed,omitempty"`
	URL                string    `json:"url,omitempty"`
	Description        string    `json:"description,omitempty"`
	AcceptanceCriteria string    `json:"acceptanceCriteria,omitempty"`
	ReproSteps         string    `json:"reproSteps,omitempty"`
	Links              []Link    `json:"links,omitempty"`
	Comments           []Comment `json:"comments,omitempty"`
}

type Link struct {
	Kind string `json:"kind"`
	ID   int    `json:"id,omitempty"`
	URL  string `json:"url,omitempty"`
	Name string `json:"name,omitempty"`
}

type Comment struct {
	By   string `json:"by"`
	At   string `json:"at"`
	Text string `json:"text"`
}

type rawItem struct {
	ID        int            `json:"id"`
	Fields    map[string]any `json:"fields"`
	Relations []struct {
		Rel        string         `json:"rel"`
		URL        string         `json:"url"`
		Attributes map[string]any `json:"attributes"`
	} `json:"relations"`
	Links struct {
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"_links"`
}

func (p *Plugin) list(ctx context.Context, wiql string, top int) (any, error) {
	if top <= 0 || top > p.cfg.MaxItems {
		top = p.cfg.MaxItems
	}
	ids, err := p.wiql(ctx, wiql, top)
	if err != nil {
		return nil, err
	}
	if len(ids) > top {
		ids = ids[:top]
	}
	items := []Item{}
	if len(ids) > 0 {
		var res struct {
			Value []rawItem `json:"value"`
		}
		body := map[string]any{"ids": ids, "errorPolicy": "omit"}
		if err := p.call(ctx, http.MethodPost, p.projectPath()+"/_apis/wit/workitemsbatch", q(), body, &res); err != nil {
			return nil, err
		}
		for _, r := range res.Value {
			if r.ID == 0 {
				continue // omitted (deleted or no access)
			}
			it := toItem(r, false)
			items = append(items, it)
		}
	}
	return map[string]any{"count": len(items), "items": items}, nil
}

func (p *Plugin) getItem(ctx context.Context, args json.RawMessage) (any, error) {
	in := struct {
		ID       int   `json:"id"`
		Comments *bool `json:"comments"`
	}{}
	if err := decode(args, &in); err != nil {
		return nil, err
	}
	if in.ID <= 0 {
		return nil, errors.New("id must be a positive work item number")
	}
	var r rawItem
	if err := p.call(ctx, http.MethodGet, p.projectPath()+"/_apis/wit/workitems/"+strconv.Itoa(in.ID), q("$expand", "relations"), nil, &r); err != nil {
		return nil, err
	}
	it := toItem(r, true)
	if in.Comments == nil || *in.Comments {
		var cs struct {
			Comments []struct {
				Text      string `json:"text"`
				CreatedBy struct {
					DisplayName string `json:"displayName"`
				} `json:"createdBy"`
				CreatedDate string `json:"createdDate"`
			} `json:"comments"`
		}
		v := url.Values{"api-version": {commentsVersion}, "$top": {"20"}, "order": {"desc"}}
		if err := p.call(ctx, http.MethodGet, p.projectPath()+"/_apis/wit/workItems/"+strconv.Itoa(in.ID)+"/comments", v, nil, &cs); err == nil {
			for _, c := range cs.Comments {
				it.Comments = append(it.Comments, Comment{By: c.CreatedBy.DisplayName, At: c.CreatedDate, Text: clip(htmlText(c.Text), 2000)})
			}
		}
	}
	return it, nil
}

func toItem(r rawItem, full bool) Item {
	f := r.Fields
	it := Item{
		ID: r.ID, Type: str(f["System.WorkItemType"]), Title: str(f["System.Title"]), State: str(f["System.State"]),
		AssignedTo: person(f["System.AssignedTo"]), Iteration: str(f["System.IterationPath"]), Area: str(f["System.AreaPath"]),
		Priority: f["Microsoft.VSTS.Common.Priority"], Changed: str(f["System.ChangedDate"]), URL: r.Links.HTML.Href,
	}
	for _, k := range []string{"Microsoft.VSTS.Scheduling.StoryPoints", "Microsoft.VSTS.Scheduling.Effort", "Microsoft.VSTS.Scheduling.Size"} {
		if v, ok := f[k]; ok && v != nil {
			it.Effort = v
			break
		}
	}
	if tags := str(f["System.Tags"]); tags != "" {
		for _, t := range strings.Split(tags, ";") {
			if t = strings.TrimSpace(t); t != "" {
				it.Tags = append(it.Tags, t)
			}
		}
	}
	if !full {
		return it
	}
	it.Description = clip(htmlText(str(f["System.Description"])), maxText)
	it.AcceptanceCriteria = clip(htmlText(str(f["Microsoft.VSTS.Common.AcceptanceCriteria"])), maxText)
	it.ReproSteps = clip(htmlText(str(f["Microsoft.VSTS.TCM.ReproSteps"])), maxText)
	for _, rel := range r.Relations {
		l := Link{Kind: relKind(rel.Rel)}
		if strings.Contains(rel.URL, "/_apis/wit/workItems/") {
			if n, err := strconv.Atoi(rel.URL[strings.LastIndex(rel.URL, "/")+1:]); err == nil {
				l.ID = n
			}
		} else {
			l.URL = rel.URL
		}
		if n, ok := rel.Attributes["name"].(string); ok {
			l.Name = n
		}
		it.Links = append(it.Links, l)
	}
	return it
}

func relKind(rel string) string {
	switch rel {
	case "System.LinkTypes.Hierarchy-Reverse":
		return "parent"
	case "System.LinkTypes.Hierarchy-Forward":
		return "child"
	case "System.LinkTypes.Related":
		return "related"
	case "System.LinkTypes.Dependency-Forward":
		return "successor"
	case "System.LinkTypes.Dependency-Reverse":
		return "predecessor"
	case "ArtifactLink":
		return "artifact"
	case "Hyperlink":
		return "hyperlink"
	case "AttachedFile":
		return "attachment"
	}
	return rel
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func person(v any) string {
	switch x := v.(type) {
	case map[string]any:
		return str(x["displayName"])
	case string:
		return x
	}
	return ""
}

var (
	blockTags = regexp.MustCompile(`(?i)<\s*(br|/p|/div|/li|/h[1-6]|/tr)\s*/?>`)
	liTag     = regexp.MustCompile(`(?i)<\s*li[^>]*>`)
	anyTag    = regexp.MustCompile(`<[^>]*>`)
	manyNL    = regexp.MustCompile(`\n{3,}`)
)

// htmlText turns work item HTML into readable plain text.
func htmlText(s string) string {
	if s == "" {
		return ""
	}
	s = blockTags.ReplaceAllString(s, "\n")
	s = liTag.ReplaceAllString(s, "- ")
	s = anyTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, " ", " ")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	return strings.TrimSpace(manyNL.ReplaceAllString(strings.Join(lines, "\n"), "\n\n"))
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…(truncated)"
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
