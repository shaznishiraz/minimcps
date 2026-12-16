# MiniMCPs

Local MCP gateway that gives coding agents project context (Postgres, GraphQL, Azure DevOps work items) behind approvals and a tamper-evident audit log.

[![CI](https://github.com/shaznishiraz/minimcps/actions/workflows/ci.yml/badge.svg)](https://github.com/shaznishiraz/minimcps/actions/workflows/ci.yml)

- Website (safety model, ISO 27001 notes): https://shaznishiraz.github.io/minimcps/
- Install: `npm install -g minimcps`, or download a binary from [Releases](https://github.com/shaznishiraz/minimcps/releases)
- Security policy: [SECURITY.md](SECURITY.md) · scan reports: [docs/security](docs/security)
- Stack decision: [docs/STACK.md](docs/STACK.md)
- UI design (Option B): [docs/DESIGN.md](docs/DESIGN.md)

## Build

```bash
go build -o bin/minimcps ./cmd/minimcps
```

## Use it in a project

```bash
cd ~/code/orders-api
minimcps init --postgres --graphql --ado   # writes minimcps.json, nothing else; pick any
minimcps secret set pg.password    # stored in the OS keychain
minimcps secret set gql.header     # optional: e.g. "Bearer eyJ…" (set headerSecret in minimcps.json)
minimcps secret set ado.pat        # PAT with Work Items (Read) only
minimcps test                      # connects only now, reports role rights
minimcps ui                        # dashboard on 127.0.0.1 for approvals and audit
```

Point your agent at it, for example Claude Code (`.mcp.json`):

```json
{ "mcpServers": { "minimcps": { "command": "minimcps", "args": ["serve", "--project", "."] } } }
```

## Tools

| Plugin | Tool | Kind |
|---|---|---|
| Postgres | `pg_list_schemas`, `pg_list_tables`, `pg_describe_table`, `pg_sample_rows`, `pg_query`, `pg_explain` | read |
| Postgres | `pg_execute` (only if `writeUser` is set; Preview is a rolled-back dry run) | write |
| GraphQL | `gql_schema_overview`, `gql_describe_operation`, `gql_describe_type`, `gql_build_request`, `gql_execute` (queries only), `gql_refresh_schema` | read |
| GraphQL | `gql_mutate` (mutations; no dry run, approval shows document and variables) | write |
| Azure DevOps | `ado_my_work_items`, `ado_get_work_item`, `ado_query_wiql` | read |

`gql_execute` reads the document and refuses mutations and subscriptions before anything is sent, so a mutation can only go through `gql_mutate`. Plain `http://` GraphQL endpoints and `allowSelfSigned` are only accepted for localhost. Redirects are never followed, so tokens are not forwarded to another host.

Writes go through `pg_execute`, which only exists when `writeUser` is set. Each write (`pg_execute`, `gql_mutate`) waits for approval in `minimcps ui` or via `minimcps pending` / `minimcps approve ID` / `minimcps deny ID --reason "…"`.

## Test

```bash
go test -race ./...
```

Postgres integration tests run only against a disposable cluster:

```bash
MINIMCPS_TEST_PG_ADMIN="host=localhost port=54329 user=postgres dbname=postgres sslmode=disable" go test ./plugins/pg
```

## Release

Push a tag like `v0.1.0`. The Release workflow reruns CI, builds 6 static binaries, writes SHA256SUMS, an SBOM and signed build provenance, creates the GitHub Release, then **stages** the npm packages with provenance (`npm stage publish`). CI cannot make a version live: a maintainer approves each staged version with 2FA on npmjs.com (Staged Packages) or with `npm stage approve <id>`, platform packages before `minimcps`.
