# AgentBridge SSH+ v2 Operational Rules

- Always verify the target profile (`profile show` or `whoami`) before performing mutating actions (`write`, `patch`, `delete`, `sql_write`, `exec`, `deploy`).
- When both `staging` and `production` profiles exist, deploy and validate on `staging` (health check, HTTP probe, and `tail error_log`) before deploying to `production`.
- Always run `--dry-run` / `dry_run: true` for `sql.execute` DML mutations and sensitive `fs.patch` edits first.
- Never upload, commit, or read `_vault/`, `.agent-bridge/`, `.hub.env`, `.env`, or private key (`*.key`, `*.pem`) files.
- Prefer `deploy.batch` (atomic multi-file release) or `turbo-deploy` (ZIP + chunked upload + remote extract) over pushing many files one by one, so rollbacks are instant via `deploy.rollback_release`.
- If a shared host disables OS shell functions (`exec` / `proc_open`), automatically fall back to `php.run` (in-process PHP execution) without stalling.
