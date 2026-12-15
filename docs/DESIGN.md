# MiniMCPs — UI design (Option B · mono black)

Status: **accepted** · 2026-12-15
Canvas: https://claude.ai/artifact/7qKn7ZCJeAyEMH5uY37T1e (boards "B1 · Dashboard", "B2 · Onboarding")

## Principles

- Black and grey first. Colour is a signal, never decoration.
- One strong accent: the primary button is solid text-colour (white on black, black on white).
- Plugins are identified by a small dot only (6–8 px), never by borders, fills or labels.
- Compact: 13 px base, 52 px top bar, 36 px controls, 10 px card radius, 6 px control radius.
- Sans for the interface, mono only for code, SQL, paths, IDs, times and numbers.
- Nothing connects, runs or writes until the user presses a button that says so.

## Tokens

| Token | Dark | Light | Use |
|---|---|---|---|
| `--bg` | `#000000` | `#ffffff` | page |
| `--surf` | `#0a0a0a` | `#fafafa` | cards, inputs, tables |
| `--raise` | `#161616` | `#f0f0f0` | active nav item, badges |
| `--line` | `#1f1f1f` | `#ebebeb` | hairlines, card borders |
| `--line2` | `#333333` | `#d4d4d4` | control borders, inactive progress |
| `--text` | `#ededed` | `#0a0a0a` | text, primary button fill |
| `--sub` | `#a1a1a1` | `#555555` | secondary text |
| `--mute` | `#7c7c7c` | `#6f6f6f` | tertiary text, timestamps |
| `--ok` | `#5fbf87` | `#2f7d4f` | healthy, passed check |
| `--err` | `#e0796b` | `#b4402f` | denied, failed check |
| `--pg` | `#7b93c4` | `#3d5f99` | Postgres dot |
| `--gql` | `#9a88c9` | `#62509a` | GraphQL dot |
| `--ado` | `#73a99c` | `#2f6f62` | Azure DevOps dot |

All text colours pass 4.5:1 on their background.

## Type

- Interface: **Geist**, weights 400 / 500 / 600; falls back to `system-ui`.
- Data: **Geist Mono** 400 / 500; falls back to `ui-monospace`.
- Sizes: 24 (onboarding title) · 20 (page title) · 14 (section) · 13 (body) · 12 (meta).
- Fonts are bundled into the binary with `go:embed`. The UI makes no requests to outside servers.

## Components

- **Button, primary:** `--text` fill, `--bg` label, 36 px tall (32 px in dense lists), radius 6.
- **Button, secondary:** transparent, 1 px `--line2` border, `--text` label.
- **Input:** `--surf` fill, 1 px `--line2` border; on focus the border becomes `--text` with a 3 px soft ring.
- **Checkbox:** 16 px, radius 4; checked = `--text` fill with an inner `--bg` square.
- **Switch:** 32×18 track, `--text` when on, `--line2` when off.
- **Pill:** 1 px `--line` border, radius 999, 12 px `--sub` text, optional status dot.
- **Card:** `--surf` fill, 1 px `--line` border, radius 10, padding 14–16.
- **Table:** in a card; 12 px `--mute` medium headers; hairline rows; mono for times, tools, args.
- **Progress (onboarding):** 6 segments, 3 px tall, `--text` done, `--line2` to do.

## Screens

1. **Onboarding:** a 620 px centered column. Steps: Plugins → Postgres → GraphQL → Azure DevOps → Safety → Agent → Review. Turned-off plugins are skipped and shown struck through.
2. **Overview:** plugin cards with switches, approvals waiting, agents, and the audit log.
3. **Approvals:** the queue plus a dry-run result; Approve / Deny.
4. **Policy:** the mode (trust reads / writes wait / strict), how waiting works, and per-tool overrides.
5. **Audit log:** filterable table; chain verification status.
