# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private
reporting instead: **Security → Report a vulnerability** on
https://github.com/shaznishiraz/minimcps/security/advisories/new

Include the version (`minimcps version`), your OS, what you did and what
happened. You can expect an acknowledgement within 5 working days. Fixes are
released as a new version with a GitHub Security Advisory.

## Supported versions

Only the latest release gets security fixes while the project is at 0.x.

## What is in scope

- Bypassing approvals or policy (a write running without approval, a mutation
  through `gql_execute`, SQL that writes through the read role)
- Tampering with the audit log without `minimcps audit verify` noticing
- Leaking secrets into config, logs, tool output or the dashboard
- Reaching the dashboard from another origin or another machine
- Supply-chain issues in the release pipeline or npm packages

## How we check

Every push, pull request, weekly schedule and release runs `govulncheck` on
macOS, Linux and Windows builds, plus the full test suite. Dated scan reports
are kept in [docs/security](docs/security). Releases ship an SBOM and signed
build provenance; verify with
`gh attestation verify <file> --repo shaznishiraz/minimcps`.
