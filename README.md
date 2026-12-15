# MiniMCPs

Local MCP gateway that gives coding agents project context (Postgres today; GraphQL and Azure DevOps next) behind approvals and a tamper-evident audit log.

- Stack decision: [docs/STACK.md](docs/STACK.md)
- UI design (Option B): [docs/DESIGN.md](docs/DESIGN.md)

## Build

```bash
go build -o bin/minimcps ./cmd/minimcps
```

## Use it in a project

```bash
cd ~/code/orders-api
minimcps init --postgres           # writes minimcps.json, nothing else
minimcps secret set pg.password    # stored in the OS keychain
minimcps test                      # connects only now, reports role rights
minimcps ui                        # dashboard on 127.0.0.1 for approvals and audit
```

Point your agent at it, for example Claude Code (`.mcp.json`):

```json
{ "mcpServers": { "minimcps": { "command": "minimcps", "args": ["serve", "--project", "."] } } }
```

Writes go through `pg_execute`, which only exists when `writeUser` is set. Each write waits for approval in `minimcps ui` or via `minimcps pending` / `minimcps approve ID` / `minimcps deny ID --reason "…"`.

## Test

```bash
go test -race ./...
```

Postgres integration tests run only against a disposable cluster:

```bash
MINIMCPS_TEST_PG_ADMIN="host=localhost port=54329 user=postgres dbname=postgres sslmode=disable" go test ./plugins/pg
```
