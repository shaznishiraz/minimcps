# minimcps

Local MCP gateway that gives coding agents (Claude Code, Codex, Cursor, …) project context from **Postgres**, **GraphQL** and **Azure DevOps**, with **human approval for every change** and a **tamper-evident audit log**.

```bash
npm install -g minimcps
cd your-project
minimcps init --postgres --graphql --ado   # writes minimcps.json only; pick what you need
minimcps test
minimcps ui                                # approvals and audit log on 127.0.0.1
```

This package contains no install scripts. npm picks the matching native binary (`minimcps-<os>-<arch>`) and `minimcps` runs it. Every release is built in GitHub Actions with npm provenance and build attestations.

Docs, safety model and ISO 27001 notes: https://shaznishiraz.github.io/minimcps/
Source: https://github.com/shaznishiraz/minimcps
