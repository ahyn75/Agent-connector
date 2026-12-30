---
name: agent-bridge
description: >-
  Connect AI agents to shared hosting servers that lack SSH or Git access using
  the SSH+ v2 encrypted protocol (mutual Host Key authentication, ECDH P-256 PFS,
  AES-256-GCM, per-packet dual signatures, stealth 404 knock token). Use this skill
  to generate a single drop-in PHP server folder + ZIP for cPanel/DirectAdmin/Plesk,
  manage files, run chunked/turbo ZIP deploys, inspect/query auto-discovered SQL
  databases, tail logs, execute shell commands or in-process PHP, and roll back releases.
---

# AgentBridge (`SSH+ v2`) Skill

AgentBridge turns any PHP 8.1+ shared host (without SSH or Git) into a hardened,
SSH-equivalent remote endpoint with zero server dependencies.

## 1. Initial Setup (60 seconds)

Generate ONE self-contained upload folder and `.zip` file:

```bash
node bin/agent-bridge.mjs pack --url=https://example.com/agent-bridge --profile=default
```

Options:
- `--stealth` — randomizes folder name to `.bridge-<8hex>` for obscurity.
- `--totp` — enables RFC 6238 TOTP 2FA on mutating operations.
- `--jail=<subdir>` — restricts this key to a subdirectory (e.g. `wp-content/themes/mytheme`).
- `--scopes=<csv>` — narrows permitted actions (e.g. `read,logs,sql_read`).
- `--from=<cidr>` — restricts client IP / CIDR.
- `--expires=<ISO8601>` — sets automatic key expiry.

The generated `<out>/<folderName>.zip` already contains `_vault/.hub.env`,
`_vault/authorized_keys`, and `_vault/host_key.json`. Upload and extract it on
the host (e.g. `public_html/<folderName>/`), then verify:

```bash
node bin/agent-bridge.mjs health --profile=default
```

> Never upload `.agent-bridge/` or `*.key` files. Your server's Host Key is
> automatically pre-pinned in `.agent-bridge/known_hosts.json`.

## 2. Core Workflows

### Using MCP Tools (when `agent-bridge-mcp` is active)
Prefer the native MCP tools: `bridge_health`, `bridge_fs_explore`, `bridge_fs_read`,
`bridge_fs_write`, `bridge_fs_patch`, `bridge_deploy_sync`, `bridge_archive`,
`bridge_exec`, `bridge_sql`, and `bridge_logs_ops`.

### Using the CLI (`node bin/agent-bridge.mjs`)
- **Explore & Edit**: `ls`, `tree`, `stat`, `read`, `search <q> --context=2`, `patch <file> --target=... --replace=... --dry-run`
- **Fast Deploy**: `deploy <file1> <file2>` (single atomic release ID), `turbo-deploy <local_dir> [remote_dest]` (ZIP + chunked upload + remote extract), `releases`, `rollback-release <release_id>`
- **Large Files**: `upload <local> [remote]` and `download <remote> [local]` (binary-safe chunked SHA-256 verified)
- **Archives**: `zip`, `unzip`, `unzip-list` (works even without `ext-zip` via pure-PHP engine)
- **Shell & PHP Fallback**: run `capabilities` first. Use `exec "<cmd>"` when shell functions are available; if cPanel disables `exec`/`proc_open`, use `php "<code>"` (in-process PHP runner).
- **Interactive Terminal**: `shell` opens an SSH-like REPL (`cd`, `ls`, `cat`, `tail`, `sql`, `php`, OS commands).
- **SQL Studio**: `dbs` auto-discovers `.env`, `wp-config.php`, `data/config.php`, and `*.sqlite`. Use `tables`, `describe`, `sql`, `sql-exec --dry-run`, `db-dump`, `db-import`.
- **Observability & Audit**: `logs`, `tail error_log 100`, `probe <url>`, `maintenance on|off`, `audit-verify`.

## 3. References
- Protocol & cryptography details: [protocol-ssh-plus-v2.md](./references/protocol-ssh-plus-v2.md)
- Full list of 50+ server actions, scopes, and MCP tools: [actions-reference.md](./references/actions-reference.md)
