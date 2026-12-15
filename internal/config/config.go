// Package config loads and validates a project's minimcps.json.
//
// The file is meant to be committed: it must never contain secrets. Secrets are
// referenced by name and resolved from the OS keychain at runtime.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// FileName is the config file looked up in the project directory.
const FileName = "minimcps.json"

// Policy modes.
const (
	ModeTrustReads = "trust_reads" // nothing waits
	ModeWritesWait = "writes_wait" // writes wait for a human (default)
	ModeStrict     = "strict"      // every call waits for a human
)

// Decisions usable in rules.
const (
	DecisionAuto  = "auto"
	DecisionAsk   = "ask"
	DecisionBlock = "block"
)

// Config is the whole of minimcps.json.
type Config struct {
	Version int     `json:"version"`
	Project string  `json:"project"`
	Policy  Policy  `json:"policy"`
	Plugins Plugins `json:"plugins"`
}

// Policy decides which tool calls run, wait for approval, or are refused.
type Policy struct {
	Mode                   string `json:"mode"`
	ApprovalTimeoutSeconds int    `json:"approvalTimeoutSeconds"`
	Rules                  []Rule `json:"rules,omitempty"`
}

// Rule overrides the mode for matching calls. The first matching rule wins.
// Tool and Agent are glob patterns (path.Match syntax); empty matches all.
type Rule struct {
	Tool     string `json:"tool"`
	Agent    string `json:"agent,omitempty"`
	Decision string `json:"decision"`
}

// Plugins holds one optional section per plugin. A nil section is off.
type Plugins struct {
	Postgres    *Postgres    `json:"postgres,omitempty"`
	GraphQL     *GraphQL     `json:"graphql,omitempty"`
	AzureDevOps *AzureDevOps `json:"azureDevOps,omitempty"`
}

// GraphQL configures the gql plugin.
type GraphQL struct {
	Enabled          bool   `json:"enabled"`
	Endpoint         string `json:"endpoint"`
	HeaderName       string `json:"headerName,omitempty"`
	HeaderSecret     string `json:"headerSecret,omitempty"`
	AllowSelfSigned  bool   `json:"allowSelfSigned,omitempty"`
	TimeoutMs        int    `json:"timeoutMs"`
	MaxResponseBytes int    `json:"maxResponseBytes"`
}

// AzureDevOps configures the ado plugin (read-only).
type AzureDevOps struct {
	Enabled      bool   `json:"enabled"`
	BaseURL      string `json:"baseUrl"`
	Organization string `json:"organization"`
	Project      string `json:"project"`
	PATSecret    string `json:"patSecret"`
	MaxItems     int    `json:"maxItems"`
}

// Postgres configures the pg plugin.
type Postgres struct {
	Enabled             bool     `json:"enabled"`
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	Database            string   `json:"database"`
	User                string   `json:"user"`
	PasswordSecret      string   `json:"passwordSecret,omitempty"`
	SSLMode             string   `json:"sslMode"`
	WriteUser           string   `json:"writeUser,omitempty"`
	WritePasswordSecret string   `json:"writePasswordSecret,omitempty"`
	RowLimit            int      `json:"rowLimit"`
	StatementTimeoutMs  int      `json:"statementTimeoutMs"`
	MaskColumns         []string `json:"maskColumns,omitempty"`
}

var (
	secretName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	identName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,62}$`)
	headerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	adoOrg     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,49}$`)
	adoProject = regexp.MustCompile(`^[^/\\:*?"<>|#%&+\x00-\x1f]{1,64}$`)
	sslModes   = map[string]bool{"disable": true, "prefer": true, "require": true, "verify-ca": true, "verify-full": true}
)

// Default returns a config with safe defaults and no plugins enabled.
func Default(project string) *Config {
	return &Config{
		Version: 1,
		Project: project,
		Policy:  Policy{Mode: ModeWritesWait, ApprovalTimeoutSeconds: 120},
	}
}

// DefaultPostgres returns a Postgres section with safe defaults.
func DefaultPostgres() *Postgres {
	return &Postgres{
		Enabled:            true,
		Host:               "localhost",
		Port:               5432,
		User:               "mcp_reader",
		PasswordSecret:     "pg.password",
		SSLMode:            "prefer",
		RowLimit:           500,
		StatementTimeoutMs: 5000,
		MaskColumns:        []string{"password", "token", "secret", "email"},
	}
}

// DefaultGraphQL returns a GraphQL section with safe defaults.
func DefaultGraphQL() *GraphQL {
	return &GraphQL{Enabled: true, Endpoint: "https://localhost:5001/graphql", TimeoutMs: 10000, MaxResponseBytes: 1 << 20}
}

// DefaultAzureDevOps returns an Azure DevOps section with safe defaults.
func DefaultAzureDevOps() *AzureDevOps {
	return &AzureDevOps{Enabled: true, BaseURL: "https://dev.azure.com", PATSecret: "ado.pat", MaxItems: 50}
}

// IsLoopback reports whether host (no port) is this machine.
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Load reads and validates dir/minimcps.json. Unknown fields are an error so
// typos never silently weaken a policy.
func Load(dir string) (*Config, error) {
	path := filepath.Join(dir, FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse decodes and validates config bytes.
func Parse(raw []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", FileName, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("parse %s: trailing data", FileName)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks every field and fills documented defaults.
func (c *Config) Validate() error {
	var errs []error
	if c.Version != 1 {
		errs = append(errs, fmt.Errorf("version must be 1"))
	}
	switch c.Policy.Mode {
	case "":
		c.Policy.Mode = ModeWritesWait
	case ModeTrustReads, ModeWritesWait, ModeStrict:
	default:
		errs = append(errs, fmt.Errorf("policy.mode %q: want trust_reads, writes_wait or strict", c.Policy.Mode))
	}
	if c.Policy.ApprovalTimeoutSeconds == 0 {
		c.Policy.ApprovalTimeoutSeconds = 120
	}
	if c.Policy.ApprovalTimeoutSeconds < 5 || c.Policy.ApprovalTimeoutSeconds > 3600 {
		errs = append(errs, fmt.Errorf("policy.approvalTimeoutSeconds must be 5..3600"))
	}
	for i, r := range c.Policy.Rules {
		if r.Tool == "" {
			errs = append(errs, fmt.Errorf("policy.rules[%d].tool is required", i))
		}
		switch r.Decision {
		case DecisionAuto, DecisionAsk, DecisionBlock:
		default:
			errs = append(errs, fmt.Errorf("policy.rules[%d].decision %q: want auto, ask or block", i, r.Decision))
		}
	}
	if p := c.Plugins.Postgres; p != nil {
		errs = append(errs, p.validate()...)
	}
	if g := c.Plugins.GraphQL; g != nil {
		errs = append(errs, g.validate()...)
	}
	if a := c.Plugins.AzureDevOps; a != nil {
		errs = append(errs, a.validate()...)
	}
	return errors.Join(errs...)
}

func (p *Postgres) validate() []error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf("plugins.postgres."+f, a...)) }
	if p.Host == "" || strings.ContainsAny(p.Host, " /?#@") {
		bad("host is missing or invalid")
	}
	if p.Port == 0 {
		p.Port = 5432
	}
	if p.Port < 1 || p.Port > 65535 {
		bad("port must be 1..65535")
	}
	if !identName.MatchString(p.Database) {
		bad("database %q is not a plain identifier", p.Database)
	}
	if !identName.MatchString(p.User) {
		bad("user %q is not a plain identifier", p.User)
	}
	if p.SSLMode == "" {
		p.SSLMode = "prefer"
	}
	if !sslModes[p.SSLMode] {
		bad("sslMode %q is not supported", p.SSLMode)
	}
	if p.PasswordSecret != "" && !secretName.MatchString(p.PasswordSecret) {
		bad("passwordSecret %q: use lowercase letters, digits, . _ -", p.PasswordSecret)
	}
	if p.WriteUser != "" && !identName.MatchString(p.WriteUser) {
		bad("writeUser %q is not a plain identifier", p.WriteUser)
	}
	if p.WritePasswordSecret != "" && !secretName.MatchString(p.WritePasswordSecret) {
		bad("writePasswordSecret %q: use lowercase letters, digits, . _ -", p.WritePasswordSecret)
	}
	if p.RowLimit == 0 {
		p.RowLimit = 500
	}
	if p.RowLimit < 1 || p.RowLimit > 10000 {
		bad("rowLimit must be 1..10000")
	}
	if p.StatementTimeoutMs == 0 {
		p.StatementTimeoutMs = 5000
	}
	if p.StatementTimeoutMs < 100 || p.StatementTimeoutMs > 600000 {
		bad("statementTimeoutMs must be 100..600000")
	}
	return errs
}

func (g *GraphQL) validate() []error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf("plugins.graphql."+f, a...)) }
	u, err := url.Parse(g.Endpoint)
	switch {
	case err != nil || u.Host == "" || u.User != nil || u.Fragment != "":
		bad("endpoint %q is not a valid URL", g.Endpoint)
	case u.Scheme == "http" && !IsLoopback(u.Hostname()):
		bad("endpoint must use https unless it is on this machine")
	case u.Scheme != "http" && u.Scheme != "https":
		bad("endpoint must be http(s)")
	}
	if g.AllowSelfSigned && (u == nil || !IsLoopback(u.Hostname())) {
		bad("allowSelfSigned is only allowed for localhost endpoints")
	}
	if g.HeaderName == "" {
		g.HeaderName = "Authorization"
	}
	if !headerName.MatchString(g.HeaderName) {
		bad("headerName %q is invalid", g.HeaderName)
	}
	if g.HeaderSecret != "" && !secretName.MatchString(g.HeaderSecret) {
		bad("headerSecret %q: use lowercase letters, digits, . _ -", g.HeaderSecret)
	}
	if g.TimeoutMs == 0 {
		g.TimeoutMs = 10000
	}
	if g.TimeoutMs < 500 || g.TimeoutMs > 120000 {
		bad("timeoutMs must be 500..120000")
	}
	if g.MaxResponseBytes == 0 {
		g.MaxResponseBytes = 1 << 20
	}
	if g.MaxResponseBytes < 1024 || g.MaxResponseBytes > 16<<20 {
		bad("maxResponseBytes must be 1024..16777216")
	}
	return errs
}

func (a *AzureDevOps) validate() []error {
	var errs []error
	bad := func(f string, v ...any) { errs = append(errs, fmt.Errorf("plugins.azureDevOps."+f, v...)) }
	if a.BaseURL == "" {
		a.BaseURL = "https://dev.azure.com"
	}
	u, err := url.Parse(a.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		bad("baseUrl must be an https URL with no query, e.g. https://dev.azure.com")
	}
	a.BaseURL = strings.TrimRight(a.BaseURL, "/")
	if !adoOrg.MatchString(a.Organization) {
		bad("organization %q is invalid", a.Organization)
	}
	if !adoProject.MatchString(a.Project) {
		bad("project %q is invalid", a.Project)
	}
	if a.PATSecret == "" {
		a.PATSecret = "ado.pat"
	}
	if !secretName.MatchString(a.PATSecret) {
		bad("patSecret %q: use lowercase letters, digits, . _ -", a.PATSecret)
	}
	if a.MaxItems == 0 {
		a.MaxItems = 50
	}
	if a.MaxItems < 1 || a.MaxItems > 200 {
		bad("maxItems must be 1..200")
	}
	return errs
}

// Write saves c to dir/minimcps.json, refusing to overwrite an existing file.
func Write(dir string, c *Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
