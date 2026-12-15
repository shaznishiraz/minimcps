# govulncheck report

- Date: 2026-12-15
- Commit: 275c48d
- Tool: govulncheck v1.11.0 (golang.org/x/vuln), database: vuln.go.dev
- Toolchain: go1.27.5 darwin/arm64
- Result: **No vulnerabilities found** (standard library + 16 shipped modules)

```
Fetching vulnerabilities from the database...

Checking the code against the vulnerabilities...

The package pattern matched the following 13 root packages:
  github.com/shaznishiraz/minimcps/internal/state
  github.com/shaznishiraz/minimcps/internal/approvals
  github.com/shaznishiraz/minimcps/internal/secrets
  github.com/shaznishiraz/minimcps/internal/audit
  github.com/shaznishiraz/minimcps/internal/config
  github.com/shaznishiraz/minimcps/internal/policy
  github.com/shaznishiraz/minimcps/internal/gateway
  github.com/shaznishiraz/minimcps/internal/ui
  github.com/shaznishiraz/minimcps/internal/httpx
  github.com/shaznishiraz/minimcps/plugins/ado
  github.com/shaznishiraz/minimcps/plugins/gql
  github.com/shaznishiraz/minimcps/plugins/pg
  github.com/shaznishiraz/minimcps/cmd/minimcps
Govulncheck scanned the following 17 modules and the go1.27.5 standard library:
  github.com/shaznishiraz/minimcps
  github.com/google/jsonschema-go@v0.4.3
  github.com/jackc/pgpassfile@v1.0.0
  github.com/jackc/pgservicefile@v0.0.0-20240606120523-5a60cdf6a761
  github.com/jackc/pgx/v5@v5.13.0
  github.com/jackc/puddle/v2@v2.2.3
  github.com/modelcontextprotocol/go-sdk@v1.9.1
  github.com/segmentio/asm@v1.1.3
  github.com/segmentio/encoding@v0.5.4
  github.com/yosida95/uritemplate/v3@v3.0.2
  github.com/zalando/go-keyring@v0.2.9
  golang.org/x/oauth2@v0.35.0
  golang.org/x/sync@v0.22.0
  golang.org/x/sys@v0.51.0
  golang.org/x/term@v0.49.0
  golang.org/x/text@v0.41.0
  golang.org/x/time@v0.15.0

No vulnerabilities found.
```
