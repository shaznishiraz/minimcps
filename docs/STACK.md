# MiniMCPs — stack decision (v1, final)

Status: **accepted** · 2026-12-15
Design canvas: https://claude.ai/artifact/7qKn7ZCJeAyEMH5uY37T1e (board "04 · Stack decision")

## Decision

MiniMCPs is **one statically linked Go binary**. It uses the standard library first and has **four direct runtime modules**. npm is only a delivery channel: it ships the signed binary, and its packages run no install scripts.

The rule is native code, few dependencies, and risk we can audit. No stack is zero-risk. This one keeps the attack surface small, and every remaining part is visible, pinned and checked.

## Why Go and not TypeScript or Rust

Earlier drafts recommended TypeScript for convenience. Strict ISO policies change the answer: the supply chain now matters more than install convenience.

| Under ISO rules | Go (chosen) | TypeScript / Node | Rust |
|---|---|---|---|
| Runtime dependencies | 4 direct, 16 shipped | MCP SDK alone pulls dozens | tokio, hyper, serde… ~100 crates |
| What ships | 1 static binary, CGO off | Node runtime + node_modules | 1 static binary |
| Memory safety | yes | yes | yes, strongest |
| Vulnerability scanning | `govulncheck`, reachable code only | `npm audit`, noisy | `cargo audit` |
| MCP SDK | official `go-sdk` | official, most mature | official `rmcp` |
| UI build chain | none: plain HTML/CSS/JS via `go:embed` | Vite + npm tree | same as Go |
| `npm i` / `npx` | yes, wrapper ships the signed binary | native | yes, same wrapper |
| Team ramp-up (.NET devs) | days | none | months |

## Dependency budget

Everything not on this list comes from the Go standard library or `golang.org/x`.

| Direct module | Why it can't be stdlib |
|---|---|
| `github.com/modelcontextprotocol/go-sdk` | MCP protocol; official and kept in step with the spec |
| `github.com/jackc/pgx/v5` | Postgres wire protocol, TLS, query cancellation |
| `github.com/zalando/go-keyring` | macOS Keychain, Windows Credential Manager, Linux Secret Service |
| `golang.org/x/term` | Read a secret from the terminal without echoing it |

**What actually ships (measured on 2026-12-15 with `go list -deps ./cmd/minimcps`): 16 third-party modules.** The direct ones above pull in:

| Pulled in by | Modules |
|---|---|
| MCP SDK | `google/jsonschema-go`, `segmentio/encoding`, `segmentio/asm`, `yosida95/uritemplate/v3`, `golang.org/x/oauth2`, `golang.org/x/sync`, `golang.org/x/time` |
| pgx | `jackc/pgpassfile`, `jackc/pgservicefile`, `jackc/puddle/v2`, `golang.org/x/text` |
| keyring / term | `golang.org/x/sys` (plus `godbus/dbus` on Linux and `danieljoos/wincred` on Windows) |

The MCP SDK accounts for most of the indirect modules. That is accepted for v1: replacing it means maintaining our own protocol implementation, which is a larger risk. CI should fail if this list grows without a matching change to this file.

- **GraphQL** uses `net/http` directly. Introspection is one POST, and requests are validated by the target server. No GraphQL library: a small lexer (`plugins/gql/document.go`) only decides which operation type a document runs, skipping strings, comments and directives, so a mutation cannot go through the query tool.
- **Azure DevOps** calls the REST API (7.1) with `net/http` and a PAT scoped to Work Items (Read). No SDK. Every tool is read-only.
- **Outbound HTTP** (`internal/httpx`): TLS 1.2+, certificate checks on (self-signed allowed only for localhost), no proxy, no redirects, response size caps.
- **Config** is `minimcps.json`, parsed with `encoding/json`. Unknown fields are an error.
- **Audit log** is append-only JSONL with a SHA-256 hash chain and an HMAC per entry. No SQLite.
- **UI** is plain HTML, CSS and JS, embedded with `go:embed`. It polls a local JSON endpoint. No framework and no npm build step.
- **Tool names** use underscores (`pg_query`, `gql_execute`), since some MCP clients reject dots.

Adding a module needs a written reason in this file and a reviewed PR.

## How writes are caught (no SQL parser)

1. Agent SQL runs as `mcp_reader` inside `BEGIN READ ONLY`.
2. Postgres rejects any write with SQLSTATE `25006` (read_only_sql_transaction).
3. The gateway turns that error into an approval request.
4. Once approved, the statement runs as `mcp_writer` in a dry-run transaction that is rolled back, and the affected row count is shown. After the user confirms, it runs again and commits.

The database enforces read-only, not our string matching. `statement_timeout`, row caps and column masking apply to every query.

## Runtime shape

```
agents (Claude Code, Codex, Cursor, any MCP client)
   │ stdio by default (no open port) · optional HTTP on 127.0.0.1 with per-client token
minimcps (one Go binary)
   ├─ tool router (prefixes: pg_*, gql_*, ado_*)
   ├─ policy engine + approval queue (auto / ask / block, per tool and per agent)
   ├─ audit log (JSONL, hash-chained, HMAC key in keychain)
   ├─ secrets (OS keychain only)
   ├─ local UI: separate `minimcps ui` process (127.0.0.1, random token, Host/Origin checks, strict CSP)
   ├─ approvals: request/decision files in an owner-only state dir, so `serve` opens no port
   └─ plugins: pg · gql · ado  (compiled in; enabled per project in minimcps.json)
```

Plugins are Go packages that implement one interface (`Tools()`, `Health()`, `PolicyHints()`). They are compiled into the binary, not loaded at runtime, so no untrusted code is ever loaded dynamically. Each project's `minimcps.json` decides which plugins are enabled.

## Onboarding rules (from design review)

- No auto-detection. The user types each connection by hand: a Postgres connection string or fields, the GraphQL URL, and the Azure DevOps org, project and PAT.
- Every plugin is optional and can be skipped and added later.
- Each plugin has a **Test** button. Nothing connects until it is pressed.
- Agent config: either copy the snippet, or let MiniMCPs add it after showing the exact diff and backing the file up.
- Nothing is written until the final **Review and save** step.

## ISO/IEC 27001:2022 Annex A mapping

| Control | How MiniMCPs supports it |
|---|---|
| 5.15 Access control · 8.2 Privileged access rights | Read-only DB role; writes need human approval; ADO token is read-scope only |
| 5.17 Authentication information | Secrets live only in the OS keychain, never in config, logs or agent output |
| 5.21 ICT supply chain security | Four direct modules (16 shipped on macOS, 17 on Linux/Windows), `go.sum` + Go checksum database, Actions pinned by commit, CycloneDX SBOM and signed SLSA provenance per release |
| 8.8 Management of technical vulnerabilities | `govulncheck` (all OSes) on every push/PR, weekly and before every release; Dependabot; dated reports in `docs/security/` |
| 8.9 Configuration management | `minimcps.json` lives in the repo, is schema-checked and changes through PR review |
| 8.11 Data masking · 8.12 Data leakage prevention | Column masking, row caps and output size caps before anything reaches a model |
| 8.15 Logging | Append-only, hash-chained audit log; HMAC key in keychain; SIEM export planned |
| 8.24 Use of cryptography | Go stdlib `crypto/*` and `crypto/tls` only; TLS 1.2+; certificate verification on by default |
| 8.25 Secure development life cycle · 8.28 Secure coding | In place: CI gates for `go vet`, gofmt, race tests on 3 OSes, Postgres integration tests, `go mod verify`. Planned: staticcheck, gosec, fuzzing, signed commits, required review |

The mapping shows how the product supports these controls. Your ISMS owner still decides on applicability and evidence.

## Build, release, install

| Stage | What happens |
|---|---|
| Build | `CGO_ENABLED=0 go build -trimpath`, reproducible, pinned toolchain |
| Sign | In place: SLSA build provenance via GitHub attestations, npm provenance. Planned: macOS codesign + notarization, Windows Authenticode |
| Ship | GitHub Releases (in place); Homebrew tap, winget (planned) |
| npm | `minimcps` launcher + `minimcps-<platform>-<arch>` packages hold only the binary, run no install scripts, and are published with npm provenance. CI only *stages* them (`npm stage publish`); a maintainer approves with 2FA before they go live |
| Verify | `gh attestation verify <file> --repo shaznishiraz/minimcps`; `npm audit signatures`. A built-in `minimcps version --verify` is planned |

## Proposed repo layout

```
cmd/minimcps/          main: serve, ui, add, test, approve, version
internal/gateway/      MCP server, tool router
internal/policy/       modes, per-tool rules, approval queue
internal/audit/        hash-chained JSONL writer + verifier
internal/secrets/      keychain wrapper
internal/config/       minimcps.json load + schema check
internal/ui/           HTTP handlers, SSE; web/ embedded assets
plugins/pg/            Postgres tools
plugins/gql/           GraphQL tools
plugins/ado/           Azure DevOps tools
npm/                   wrapper + per-platform package manifests
docs/                  this file, threat model, plugin guide
```

## Open items before coding

- Minimum Go version to pin (current stable at project start).
- Whether HTTP transport ships in v1 or stays behind a flag (stdio covers Claude Code, Codex and Cursor).
- SIEM export format (syslog RFC 5424 vs JSON over HTTPS).
- Code-signing certificates: who holds the Apple Developer and Authenticode keys.
