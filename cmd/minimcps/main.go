// Command minimcps is a local MCP gateway that gives coding agents project
// context behind approvals and an audit log.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/term"

	"github.com/shaznishiraz/minimcps/internal/approvals"
	"github.com/shaznishiraz/minimcps/internal/audit"
	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/gateway"
	"github.com/shaznishiraz/minimcps/internal/policy"
	"github.com/shaznishiraz/minimcps/internal/secrets"
	"github.com/shaznishiraz/minimcps/internal/state"
	"github.com/shaznishiraz/minimcps/internal/ui"
	"github.com/shaznishiraz/minimcps/plugins/ado"
	"github.com/shaznishiraz/minimcps/plugins/gql"
	"github.com/shaznishiraz/minimcps/plugins/pg"
)

const usage = `minimcps — local MCP gateway for coding agents

Usage:
  minimcps init     [--project DIR] [--postgres] [--graphql] [--ado]
                                                  write a starter minimcps.json
  minimcps secret   set|delete NAME [--project DIR] store a secret in the OS keychain
  minimcps test     [--project DIR]                 test each enabled plugin's connection
  minimcps serve    [--project DIR]                 run the MCP server on stdio (for agents)
  minimcps ui       [--project DIR] [--addr A]      open the local dashboard
  minimcps pending  [--project DIR]                 list calls waiting for approval
  minimcps approve  ID [--project DIR]              approve a waiting call
  minimcps deny     ID [--reason R] [--project DIR] deny a waiting call
  minimcps audit    verify [--project DIR]          verify the audit log chain
  minimcps version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "secret":
		err = cmdSecret(args)
	case "test":
		err = cmdTest(ctx, args)
	case "serve":
		err = cmdServe(ctx, args)
	case "ui":
		err = cmdUI(ctx, args)
	case "pending":
		err = cmdPending(args)
	case "approve", "deny":
		err = cmdDecide(cmd == "approve", args)
	case "audit":
		err = cmdAudit(args)
	case "version", "--version", "-v":
		fmt.Println("minimcps", gateway.Version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "minimcps:", err)
		os.Exit(1)
	}
}

// flags parses the common --project flag and returns positional args.
func flags(name string, args []string, extra func(*flag.FlagSet)) (string, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dir := fs.String("project", ".", "project directory containing minimcps.json")
	if extra != nil {
		extra(fs)
	}
	// Allow flags after positional args: minimcps approve ID --project x
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", nil, err
		}
		args = fs.Args()
		if len(args) > 0 {
			pos = append(pos, args[0])
			args = args[1:]
		}
	}
	return *dir, pos, nil
}

func load(dir string) (*config.Config, *state.Project, secrets.Store, error) {
	cfg, err := config.Load(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	proj, err := state.Open(dir)
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, proj, secrets.Keychain{ProjectID: proj.ID}, nil
}

func cmdInit(args []string) error {
	var withPG, withGQL, withADO bool
	dir, _, err := flags("init", args, func(fs *flag.FlagSet) {
		fs.BoolVar(&withPG, "postgres", false, "add a Postgres section")
		fs.BoolVar(&withGQL, "graphql", false, "add a GraphQL section")
		fs.BoolVar(&withADO, "ado", false, "add an Azure DevOps section")
	})
	if err != nil {
		return err
	}
	abs, _ := filepath.Abs(dir)
	c := config.Default(filepath.Base(abs))
	if withPG {
		c.Plugins.Postgres = config.DefaultPostgres()
		c.Plugins.Postgres.Database = "app_dev"
	}
	if withGQL {
		c.Plugins.GraphQL = config.DefaultGraphQL()
	}
	if withADO {
		c.Plugins.AzureDevOps = config.DefaultAzureDevOps()
		c.Plugins.AzureDevOps.Organization = "your-org"
		c.Plugins.AzureDevOps.Project = "your-project"
	}
	if err := config.Write(dir, c); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; edit it instead", config.FileName)
		}
		return err
	}
	fmt.Printf("Wrote %s. Nothing else was changed.\n", filepath.Join(dir, config.FileName))
	var next []string
	if withPG {
		next = append(next, "edit plugins.postgres, then: minimcps secret set pg.password")
	}
	if withGQL {
		next = append(next, "edit plugins.graphql.endpoint; if the API needs auth, set headerSecret (e.g. \"gql.header\") and: minimcps secret set gql.header   (value like: Bearer eyJ…)")
	}
	if withADO {
		next = append(next, "edit plugins.azureDevOps organization/project, then: minimcps secret set ado.pat   (PAT with Work Items: Read only)")
	}
	if len(next) > 0 {
		fmt.Println("Next:\n  - " + strings.Join(next, "\n  - ") + "\n  - minimcps test")
	}
	return nil
}

func cmdSecret(args []string) error {
	dir, pos, err := flags("secret", args, nil)
	if err != nil {
		return err
	}
	if len(pos) != 2 || (pos[0] != "set" && pos[0] != "delete") {
		return errors.New("usage: minimcps secret set|delete NAME")
	}
	proj, err := state.Open(dir)
	if err != nil {
		return err
	}
	store := secrets.Keychain{ProjectID: proj.ID}
	if pos[0] == "delete" {
		return store.Delete(pos[1])
	}
	var value string
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "Value for %s (not shown): ", pos[1])
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		value = string(b)
	} else {
		line, err := bufio.NewReader(io.LimitReader(os.Stdin, 64*1024)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		value = strings.TrimRight(line, "\r\n")
	}
	if value == "" {
		return errors.New("empty value; nothing stored")
	}
	if err := store.Set(pos[1], value); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Stored %s in the OS keychain.\n", pos[1])
	return nil
}

func cmdTest(ctx context.Context, args []string) error {
	dir, _, err := flags("test", args, nil)
	if err != nil {
		return err
	}
	cfg, _, store, err := load(dir)
	if err != nil {
		return err
	}
	ran := false
	if p := cfg.Plugins.Postgres; p != nil && p.Enabled {
		ran = true
		fmt.Printf("postgres  %s@%s:%d/%s\n", p.User, p.Host, p.Port, p.Database)
		tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		pl, err := pg.Open(tctx, *p, store)
		if err != nil {
			fmt.Printf("  ✕ %v\n", err)
			return errors.New("postgres test failed")
		}
		defer pl.Close()
		h, err := pl.Check(tctx)
		if err != nil {
			fmt.Printf("  ✕ %v\n", err)
			return errors.New("postgres test failed")
		}
		fmt.Printf("  ✓ signed in as %s · Postgres %s · %d tables visible\n", h.User, h.ServerVersion, h.Tables)
		switch {
		case h.Superuser:
			fmt.Println("  ! this role is a superuser. Use a dedicated read-only role.")
		case h.WritableTables > 0:
			fmt.Printf("  ! this role can modify %d tables. Queries still run read-only, but a read-only role is safer.\n", h.WritableTables)
		default:
			fmt.Println("  ✓ role cannot modify any table")
		}
		if h.WritesAvailable {
			fmt.Printf("  · pg_execute is on (write role %s); every write waits for approval unless a rule says otherwise\n", p.WriteUser)
		}
	}
	failed := false
	if g := cfg.Plugins.GraphQL; g != nil && g.Enabled {
		ran = true
		fmt.Printf("graphql   %s\n", g.Endpoint)
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		pl, err := gql.Open(*g, store, nil)
		if err == nil {
			var h gql.Health
			if h, err = pl.Check(tctx); err == nil {
				fmt.Printf("  ✓ schema read · %d queries · %d mutations · %d types\n", h.Queries, h.Mutations, h.Types)
				fmt.Println("  · introspection is open on this endpoint: fine for local dev, keep it off in production")
			}
		}
		if err != nil {
			fmt.Printf("  ✕ %v\n", err)
			failed = true
		}
	}
	if a := cfg.Plugins.AzureDevOps; a != nil && a.Enabled {
		ran = true
		fmt.Printf("azure-devops  %s/%s/%s\n", a.BaseURL, a.Organization, a.Project)
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		pl, err := ado.Open(*a, store, nil)
		if err == nil {
			var h ado.Health
			if h, err = pl.Check(tctx); err == nil {
				fmt.Printf("  ✓ token accepted · project %q · %d open items assigned to you\n", h.Project, h.AssignedToYou)
				fmt.Println("  · MiniMCPs only reads. Make sure the PAT has only the Work Items (Read) scope.")
			}
		}
		if err != nil {
			fmt.Printf("  ✕ %v\n", err)
			failed = true
		}
	}
	if !ran {
		fmt.Println("No plugins are enabled in", config.FileName)
	}
	if failed {
		return errors.New("one or more plugins failed their test")
	}
	return nil
}

func cmdServe(ctx context.Context, args []string) error {
	dir, _, err := flags("serve", args, nil)
	if err != nil {
		return err
	}
	cfg, proj, store, err := load(dir)
	if err != nil {
		return err
	}
	key, err := audit.LoadOrCreateKey(store)
	if err != nil {
		return err
	}
	log, err := audit.Open(proj.AuditDir(), key)
	if err != nil {
		return err
	}
	defer log.Close()

	var plugins []gateway.Plugin
	if p := cfg.Plugins.Postgres; p != nil && p.Enabled {
		pl, err := pg.Open(ctx, *p, store)
		if err != nil {
			return fmt.Errorf("postgres: %w", err)
		}
		defer pl.Close()
		plugins = append(plugins, pl)
	}
	if c := cfg.Plugins.GraphQL; c != nil && c.Enabled {
		pl, err := gql.Open(*c, store, nil)
		if err != nil {
			return fmt.Errorf("graphql: %w", err)
		}
		plugins = append(plugins, pl)
	}
	if c := cfg.Plugins.AzureDevOps; c != nil && c.Enabled {
		pl, err := ado.Open(*c, store, nil)
		if err != nil {
			return fmt.Errorf("azure devops: %w", err)
		}
		plugins = append(plugins, pl)
	}
	g := gateway.New(policy.New(cfg.Policy), approvals.New(proj), log,
		time.Duration(cfg.Policy.ApprovalTimeoutSeconds)*time.Second, plugins...)
	fmt.Fprintf(os.Stderr, "minimcps %s serving %d plugin(s) on stdio · audit %s\n", gateway.Version, len(plugins), log.Path())
	return g.Server.Run(ctx, &mcp.StdioTransport{})
}

func cmdUI(ctx context.Context, args []string) error {
	var addr string
	dir, _, err := flags("ui", args, func(fs *flag.FlagSet) { fs.StringVar(&addr, "addr", "127.0.0.1:0", "loopback address to listen on") })
	if err != nil {
		return err
	}
	cfg, proj, _, err := load(dir)
	if err != nil {
		return err
	}
	srv, err := ui.New(cfg, proj)
	if err != nil {
		return err
	}
	ln, url, err := srv.Listen(addr)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	fmt.Printf("MiniMCPs dashboard for %s\nOpen: %s\n(Keep this link private. It stops working when you stop this command with Ctrl+C.)\n", cfg.Project, url)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func cmdPending(args []string) error {
	dir, _, err := flags("pending", args, nil)
	if err != nil {
		return err
	}
	proj, err := state.Open(dir)
	if err != nil {
		return err
	}
	list, err := approvals.New(proj).Pending()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("Nothing waiting.")
		return nil
	}
	for _, r := range list {
		fmt.Printf("%s  %s → %s  (%s ago)\n  %s\n", r.ID, r.Agent, r.Tool, time.Since(r.Created).Round(time.Second), r.Args)
		if r.Preview != "" {
			fmt.Printf("  %s\n", r.Preview)
		}
	}
	return nil
}

func cmdDecide(approve bool, args []string) error {
	var reason string
	dir, pos, err := flags("decide", args, func(fs *flag.FlagSet) { fs.StringVar(&reason, "reason", "", "reason sent to the agent") })
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: minimcps approve|deny ID (see: minimcps pending)")
	}
	proj, err := state.Open(dir)
	if err != nil {
		return err
	}
	if err := approvals.New(proj).Decide(pos[0], approve, reason, "cli"); err != nil {
		return err
	}
	if approve {
		fmt.Println("Approved", pos[0])
	} else {
		fmt.Println("Denied", pos[0])
	}
	return nil
}

func cmdAudit(args []string) error {
	dir, pos, err := flags("audit", args, nil)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "verify" {
		return errors.New("usage: minimcps audit verify")
	}
	proj, err := state.Open(dir)
	if err != nil {
		return err
	}
	key, err := audit.LoadOrCreateKey(secrets.Keychain{ProjectID: proj.ID})
	if err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(proj.AuditDir(), "*.jsonl"))
	bad := 0
	for _, f := range files {
		n, err := audit.VerifyFile(f, key)
		if err != nil {
			bad++
			fmt.Printf("✕ %s: %d good entries, then %v\n", filepath.Base(f), n, err)
			continue
		}
		fmt.Printf("✓ %s: %d entries\n", filepath.Base(f), n)
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d audit files failed verification", bad, len(files))
	}
	fmt.Printf("All %d audit file(s) verified.\n", len(files))
	return nil
}
