# AgentBridge Server Actions & Scopes Reference

| Category | Action | Required Scope | Description |
| --- | --- | --- | --- |
| Auth | `auth.challenge` / `auth.open` | public (knock) | Mutual-auth ECDH P-256 handshake |
| Auth | `auth.whoami` | `read` | Active key fingerprint, host key, jail, and scopes |
| Auth | `auth.rekey` | `read` | Rotate `c2s_key` and `s2c_key` mid-session |
| Auth | `auth.close` | session | Terminate and erase server session |
| Shell | `shell.capabilities` | `read` | Detect `proc_open`/`exec`/`shell_exec`/`popen`, PHP CLI, Git/Composer/WP |
| Shell | `shell.exec` | `exec` | Run OS command in jailed `cwd` with timeout |
| Shell | `php.run` | `exec` | Execute PHP in-process (works when OS shell is disabled) |
| Shell | `php.lint` | `read` | Validate PHP syntax via `TOKEN_PARSE` |
| Files | `fs.list` / `fs.tree` / `fs.stat` / `fs.manifest` | `read` | Explore directories, metadata, SHA-256 manifests |
| Files | `fs.read` / `fs.search` | `read` | Read (UTF-8/base64/line range) or regex search with `context_lines` |
| Files | `fs.write` / `fs.patch` | `write` | Atomic write / multi-hunk patch with diff preview & PHP syntax guard |
| Files | `fs.mkdir` / `fs.copy` / `fs.chmod` / `fs.touch` | `write` | Directory & metadata ops |
| Files | `fs.move` | `write`, `delete` | Move/rename with optional overwrite backup |
| Files | `fs.delete` | `delete` | Delete file or directory (`recursive: true` creates ZIP backup) |
| Transfer | `fs.upload_chunk` / `fs.upload_commit` | `write` | Multi-chunk binary-safe SHA-256 verified upload |
| Transfer | `fs.download_chunk` | `read` | Multi-chunk binary-safe download |
| Backups | `fs.backups` / `fs.rollback` | `read` / `write` | List & restore per-file backups |
| Archive | `archive.list` / `archive.zip` / `archive.unzip` | `read` / `write` | `ZipArchive` or pure-PHP ZIP engine with Zip-Slip & bomb protection |
| Deploy | `deploy.batch` / `deploy.releases` / `deploy.rollback_release` | `write` / `read` | Pre-validated atomic multi-file releases & 1-command full rollback |
| Logs | `logs.discover` / `logs.tail` / `logs.clear` | `logs` (+`write`) | Discover/tail error logs with automatic secret redaction |
| SQL | `sql.connections` / `sql.tables` / `sql.describe` | `sql_read` | Auto-discover `.env`, `wp-config.php`, `data/config.php`, `*.sqlite` |
| SQL | `sql.query` | `sql_read` | Read-only single query (masks sensitive columns unless `sql_unmasked`) |
| SQL | `sql.execute` | `sql_write` (+`sql_ddl`) | Parameterized DML/DDL with `dry_run` rollback & `WHERE` guard |
| SQL | `sql.dump` / `sql.import` | `sql_read` / `sql_write` | Portable SQL dump & transactional multi-statement import |
| Diag | `diag.health` / `diag.phpinfo` / `diag.env` / `diag.openapi` | `read` | Diagnostics (secrets always redacted in `diag.env`) |
| Ops | `ops.opcache_reset` / `ops.maintenance` / `ops.http_probe` | `ops` | OPcache flush, `.maintenance` toggle, SSRF-safe HTTP probe |
| Audit | `ops.audit_tail` / `ops.audit_verify` | `logs` | Read and cryptographically verify SHA-256 hash chain |
| Ops | `ops.watch_check` / `ops.github_sync` | `ops` (+`write`) | Log error watcher & GitHub Contents API sync |
| Webhooks | `webhook.inbox` / `webhook.ack` / `webhook.send` | `webhooks` | Signed inbound/outbound webhook inbox |
