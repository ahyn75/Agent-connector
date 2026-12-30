/**
 * AgentBridge SSH+ v2 — Comprehensive End-to-End Automated Test Suite
 *
 * Spawns a real PHP built-in server (`D:\xampp\php\php.exe -S`) in an isolated
 * temp directory and verifies every security, crypto, filesystem, transfer,
 * archive, release, shell, SQL, audit, TOTP, MCP stdio, and installer feature.
 */

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { BridgeClient } from '../lib/client.mjs';
import { getProfile, loadKnownHosts, saveKnownHosts } from '../lib/config-store.mjs';
import { computeTotpCode, sha256Hex } from '../lib/crypto-sshplus.mjs';
import { installSkillOrPlugin, packServerBundle } from '../lib/packager.mjs';
import { buildZipBuffer } from '../lib/zip.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function findPhp() {
  const candidates = ['D:\\xampp\\php\\php.exe', 'php'];
  for (const c of candidates) {
    const r = spawnSync(c, ['-v'], { encoding: 'utf8' });
    if (r.status === 0) return c;
  }
  throw new Error('PHP binary not found.');
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
    srv.on('error', reject);
  });
}

function waitForServer(port, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const sock = net.connect(port, '127.0.0.1');
      sock.once('connect', () => {
        sock.destroy();
        resolve();
      });
      sock.once('error', () => {
        sock.destroy();
        if (Date.now() > deadline) reject(new Error('PHP server failed to start in time.'));
        else setTimeout(attempt, 80);
      });
    };
    attempt();
  });
}

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`[PASS] ${name}`);
  } catch (err) {
    failed++;
    console.error(`[FAIL] ${name} — ${err?.stack || err?.message || err}`);
  }
}

async function run() {
  const phpBin = findPhp();
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'agentbridge_e2e_'));
  const webRoot = path.join(tmpBase, 'public_html');
  const localProject = path.join(tmpBase, 'local_proj');
  const configDir = path.join(localProject, '.agent-bridge');
  fs.mkdirSync(webRoot, { recursive: true });
  fs.mkdirSync(localProject, { recursive: true });

  // Seed sample site files
  fs.writeFileSync(path.join(webRoot, 'index.php'), "<?php\necho 'Hello AgentBridge';\n");
  fs.writeFileSync(path.join(webRoot, 'app.php'), "<?php\nfunction greeting(): string {\n    return 'salam';\n}\n");
  fs.writeFileSync(path.join(webRoot, 'old.txt'), 'delete me in batch');
  fs.writeFileSync(path.join(webRoot, '.env'), 'DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_DATABASE=laravel_demo\nDB_USERNAME=root\nDB_PASSWORD=super_secret_env\n');
  fs.writeFileSync(path.join(webRoot, 'wp-config.php'), "<?php\ndefine('DB_NAME', 'wp_demo');\ndefine('DB_USER', 'wp_user');\ndefine('DB_PASSWORD', 'wp_secret_pw');\ndefine('DB_HOST', 'localhost:3307');\n$table_prefix = 'wp_ab_';\n");
  const logLines = Array.from({ length: 40 }, (_, i) => `[2026-12-30 12:00:${String(i).padStart(2, '0')}] INFO line ${i} password=secret_${i} Bearer tok_${i}_abcdef`);
  logLines.push('[2026-12-30 12:01:00] PHP Fatal error: Uncaught RuntimeException otp_code=778899');
  fs.writeFileSync(path.join(webRoot, 'error_log'), logLines.join('\n') + '\n');

  // Seed a real SQLite database inside webRoot/database/app.sqlite
  fs.mkdirSync(path.join(webRoot, 'database'), { recursive: true });
  const sqliteFile = path.join(webRoot, 'database', 'app.sqlite');
  const seedSql = `
    $pdo = new PDO('sqlite:${sqliteFile.replace(/\\/g, '/')}');
    $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, password_hash TEXT)');
    $pdo->exec("INSERT INTO users (name, email, password_hash) VALUES ('Alice', 'alice@example.com', 'hash_secret_123'), ('Bob', 'bob@example.com', 'hash_secret_456')");
  `;
  const seedRes = spawnSync(phpBin, ['-r', seedSql], { encoding: 'utf8' });
  assert.equal(seedRes.status, 0, `SQLite seed failed: ${seedRes.stderr}`);

  const port = await getFreePort();
  const phpProc = spawn(phpBin, ['-S', `127.0.0.1:${port}`, '-t', webRoot], { stdio: 'ignore' });
  let packed;
  let totpPacked;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    await waitForServer(port);

    // 1. PHP Syntax Checks
    await test('1. PHP syntax lint on server template files', () => {
      for (const rel of ['index.php', 'webhook.php', 'core/AgentBridgeEngine.php']) {
        const file = path.join(REPO_ROOT, 'server-template', 'agent-bridge', rel);
        const r = spawnSync(phpBin, ['-l', file], { encoding: 'utf8' });
        assert.equal(r.status, 0, `php -l failed for ${rel}: ${r.stdout} ${r.stderr}`);
      }
    });

    // 2. 1-Command Pack Provisioning
    await test('2. 1-command pack generates stealth folder, ZIP, host key & pinned profile', () => {
      packed = packServerBundle({
        url: `${baseUrl}/my-bridge`,
        profile: 'main',
        outDir: webRoot,
        configDir,
        projectDir: localProject,
        folderName: '.bridge-test',
        rootOffset: '..',
        createZip: true,
      });
      // Update profile URL to match actual folder name
      packed.remoteUrl = `${baseUrl}/.bridge-test/index.php`;
      assert.equal(packed.ok, true);
      assert.ok(fs.existsSync(path.join(packed.bundleDir, '_vault', '.hub.env')));
      assert.ok(fs.existsSync(path.join(packed.bundleDir, '_vault', 'authorized_keys')));
      assert.ok(fs.existsSync(path.join(packed.bundleDir, '_vault', 'host_key.json')));
      assert.ok(fs.existsSync(packed.zipPath));
      assert.ok(fs.existsSync(packed.clientKeyFile));
      const kh = loadKnownHosts(configDir);
      assert.ok(Object.values(kh).some((v) => v.fingerprint === packed.hostKeyFingerprint));
    });

    // Fix URL in config to point at the placed .bridge-test folder for direct php -S testing
    const cfgPath = path.join(configDir, 'config.json');
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    cfg.profiles.main.remoteUrl = `${baseUrl}/.bridge-test/index.php`;
    fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
    const khInit = loadKnownHosts(configDir);
    const oldEntry = Object.values(khInit)[0];
    saveKnownHosts(configDir, { [`${baseUrl}/.bridge-test/index.php`]: oldEntry });

    const profile = getProfile(configDir, 'main');
    const client = new BridgeClient(profile);

    // 3. Stealth 404 & Knock Defense
    await test('3. Stealth 404 hides endpoint without X-Agent-Knock token', async () => {
      const res = await fetch(`${baseUrl}/.bridge-test/index.php`);
      assert.equal(res.status, 404);
      const html = await res.text();
      assert.match(html, /404 Not Found/i);
    });

    // 4. SSH+ v2 Mutual Handshake, MITM Rejection, Compression, Replay & Instant Revocation
    await test('4a. SSH+ v2 mutual handshake succeeds & verifies Host Key + server_proof', async () => {
      const sess = await client.handshake();
      assert.equal(sess.protocol, 'ssh_plus_v2');
      assert.equal(sess.hostKeyStatus, 'verified');
      assert.equal(sess.hostKeyFingerprint, packed.hostKeyFingerprint);
      const who = await client.call('auth.whoami');
      assert.equal(who.ok, true);
      assert.equal(who.data.key_fingerprint, packed.clientFingerprint);
    });

    await test('4b. Tampered known_hosts fingerprint triggers HOST_KEY_MISMATCH abort', async () => {
      const badCfgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ab_mitm_'));
      fs.mkdirSync(path.join(badCfgDir, 'keys'), { recursive: true });
      fs.mkdirSync(path.join(badCfgDir, 'sessions'), { recursive: true });
      fs.copyFileSync(profile.keyFile, path.join(badCfgDir, 'keys', 'main.key'));
      saveKnownHosts(badCfgDir, {
        [profile.remoteUrl]: { fingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', hostKeyOpenssh: '' },
      });
      const mitmClient = new BridgeClient({
        ...profile,
        configDir: badCfgDir,
        keyFile: path.join(badCfgDir, 'keys', 'main.key'),
        sessionFile: path.join(badCfgDir, 'sessions', 'main.session.json'),
      });
      await assert.rejects(() => mitmClient.handshake(), /HOST_KEY_MISMATCH/);
      fs.rmSync(badCfgDir, { recursive: true, force: true });
    });

    await test('4c. Mid-session rekeying rotates session keys seamlessly', async () => {
      const before = JSON.parse(fs.readFileSync(profile.sessionFile, 'utf8'));
      const rk = await client.rekey();
      assert.equal(rk.ok, true);
      assert.equal(rk.data.rekeyed, true);
      const after = JSON.parse(fs.readFileSync(profile.sessionFile, 'utf8'));
      assert.notEqual(before.c2sKey, after.c2sKey);
      const ping = await client.call('auth.whoami');
      assert.equal(ping.ok, true);
    });

    await test('4d. Compressed payload (>512 bytes) round-trips cleanly', async () => {
      const bigText = '<?php\n// ' + 'AgentBridge-Compress-Test '.repeat(80) + '\nreturn true;\n';
      const w = await client.call('fs.write', { path: 'big_test.php', content: bigText });
      assert.equal(w.ok, true);
      const r = await client.call('fs.read', { path: 'big_test.php' });
      assert.equal(r.ok, true);
      assert.equal(r.data.content, bigText);
    });

    // 5. Filesystem, Patching, PHP Guard, Secret Protection & Chunked Transfer
    await test('5a. Filesystem blocks secrets, validates PHP syntax, patches & searches with context', async () => {
      const sec = await client.call('fs.read', { path: '.env' });
      assert.equal(sec.ok, false);
      assert.equal(sec.error, 'secret_path_denied');

      const vaultRead = await client.call('fs.read', { path: '.bridge-test/_vault/.hub.env' });
      assert.equal(vaultRead.ok, false);
      assert.equal(vaultRead.error, 'secret_path_denied');

      const badPhp = await client.call('fs.write', { path: 'broken.php', content: '<?php function oops( { return ;' });
      assert.equal(badPhp.ok, false);
      assert.equal(badPhp.error, 'php_syntax_error');

      const dryPatch = await client.call('fs.patch', {
        path: 'app.php',
        edits: [{ target: "return 'salam';", replacement: "return 'hello world';" }],
        dry_run: true,
      });
      assert.equal(dryPatch.ok, true);
      assert.equal(dryPatch.data.dry_run, true);
      assert.match(dryPatch.data.diff_preview, /hello world/);

      const afterDry = await client.call('fs.read', { path: 'app.php' });
      assert.match(afterDry.data.content, /salam/);

      const search = await client.call('fs.search', { query: 'greeting', context_lines: 1 });
      assert.equal(search.ok, true);
      assert.ok(search.data.match_count >= 1);
      assert.ok(Array.isArray(search.data.matches[0].before));
      assert.ok(Array.isArray(search.data.matches[0].after));
    });

    await test('5b. Chunked binary upload & download match exact SHA-256', async () => {
      const rawBin = crypto.randomBytes(190 * 1024); // 190 KB random binary
      const srcBin = path.join(tmpBase, 'sample.bin');
      const dstBin = path.join(tmpBase, 'downloaded.bin');
      fs.writeFileSync(srcBin, rawBin);

      const up = await client.uploadFile(srcBin, 'uploads_test/sample.bin', { chunkSize: 64 * 1024, validatePhp: false });
      assert.equal(up.ok, true);
      assert.equal(up.data.chunks, 3);
      assert.equal(up.data.sha256, sha256Hex(rawBin));

      const down = await client.downloadFile('uploads_test/sample.bin', dstBin, { chunkSize: 64 * 1024 });
      assert.equal(down.ok, true);
      assert.equal(down.data.sha256, sha256Hex(rawBin));
      assert.equal(sha256Hex(fs.readFileSync(dstBin)), sha256Hex(rawBin));
    });

    // 6. Pure-PHP ZIP Archive & Zip-Slip Protection
    await test('6. Pure-PHP ZIP create/list/extract works & blocks Zip-Slip attack', async () => {
      const zCreate = await client.call('archive.zip', { output: 'test_bundle.zip', paths: ['app.php', 'index.php'] });
      assert.equal(zCreate.ok, true);
      assert.equal(zCreate.data.files, 2);

      const zList = await client.call('archive.list', { path: 'test_bundle.zip' });
      assert.equal(zList.ok, true);
      assert.equal(zList.data.count, 2);

      const zExt = await client.call('archive.unzip', { path: 'test_bundle.zip', destination: 'extracted_test' });
      assert.equal(zExt.ok, true);
      assert.equal(zExt.data.extracted_files, 2);

      // Craft a malicious Zip-Slip archive
      const evilZip = buildZipBuffer([{ name: '../../evil.php', data: '<?php echo "pwned";' }]);
      const upEvil = await client.call('fs.write', {
        path: 'evil.zip',
        content: evilZip.toString('base64'),
        encoding: 'base64',
        validate_php: false,
      });
      assert.equal(upEvil.ok, true);
      const blocked = await client.call('archive.unzip', { path: 'evil.zip', destination: 'extracted_test' });
      assert.equal(blocked.ok, false);
      assert.match(blocked.error, /invalid_path|zip_slip_denied|path_escape_denied/);
    });

    // 7. Atomic Batch Release & Full Rollback
    await test('7. Atomic deploy.batch applies & rollback_release restores exact state', async () => {
      const preIndex = fs.readFileSync(path.join(webRoot, 'index.php'), 'utf8');
      const preApp = fs.readFileSync(path.join(webRoot, 'app.php'), 'utf8');
      const preOld = fs.readFileSync(path.join(webRoot, 'old.txt'), 'utf8');

      const rel = await client.call('deploy.batch', {
        label: 'test-release',
        writes: [
          { path: 'index.php', content: "<?php echo 'v2';" },
          { path: 'new_created.php', content: "<?php echo 'new';" },
        ],
        patches: [
          { path: 'app.php', edits: [{ target: 'salam', replacement: 'dorood' }] },
        ],
        deletes: ['old.txt'],
      });
      assert.equal(rel.ok, true);
      const relId = rel.data.release_id;
      assert.match(relId, /^rel_/);
      assert.equal(fs.existsSync(path.join(webRoot, 'new_created.php')), true);
      assert.equal(fs.existsSync(path.join(webRoot, 'old.txt')), false);

      const rb = await client.call('deploy.rollback_release', { release_id: relId });
      assert.equal(rb.ok, true);
      assert.equal(fs.readFileSync(path.join(webRoot, 'index.php'), 'utf8'), preIndex);
      assert.equal(fs.readFileSync(path.join(webRoot, 'app.php'), 'utf8'), preApp);
      assert.equal(fs.readFileSync(path.join(webRoot, 'old.txt'), 'utf8'), preOld);
      assert.equal(fs.existsSync(path.join(webRoot, 'new_created.php')), false);
    });

    // 8. Smart Shell & PHP In-Process Runner
    await test('8. shell.capabilities, shell.exec & php.run execute cleanly', async () => {
      const caps = await client.call('shell.capabilities');
      assert.equal(caps.ok, true);
      assert.equal(caps.data.php_run_available, true);

      const phpRun = await client.call('php.run', { code: 'echo "calc=" . (21 * 2); return ["ok" => true];' });
      assert.equal(phpRun.ok, true);
      assert.equal(phpRun.data.output, 'calc=42');
      assert.deepEqual(phpRun.data.return_value, { ok: true });

      if (caps.data.shell_available) {
        const sh = await client.call('shell.exec', { command: 'echo AGENTBRIDGE_SHELL_OK' });
        assert.equal(sh.ok, true);
        assert.match(sh.data.stdout, /AGENTBRIDGE_SHELL_OK/);
      }
    });

    // 9. Universal SQL Auto-Discovery, Masking, Dry-Run, Dump & Import
    await test('9. SQL auto-discovers .env, wp-config.php & SQLite; query/dry-run/dump/import work', async () => {
      const conns = await client.call('sql.connections');
      assert.equal(conns.ok, true);
      const names = conns.data.connections.map((c) => c.name);
      assert.ok(names.includes('dotenv'), 'should discover .env');
      assert.ok(names.includes('wordpress'), 'should discover wp-config.php');
      assert.ok(names.includes('sqlite:database/app.sqlite'), 'should discover SQLite file');

      const db = 'sqlite:database/app.sqlite';
      const tables = await client.call('sql.tables', { db });
      assert.equal(tables.ok, true);
      assert.equal(tables.data.tables[0].table_name, 'users');

      const q = await client.call('sql.query', { db, sql: 'SELECT id, name, password_hash FROM users ORDER BY id' });
      assert.equal(q.ok, true);
      assert.equal(q.data.rows[0].name, 'Alice');
      assert.equal(q.data.rows[0].password_hash, '[REDACTED]');

      const dry = await client.call('sql.execute', { db, sql: "UPDATE users SET name='Ghost' WHERE id=1", dry_run: true });
      assert.equal(dry.ok, true);
      assert.equal(dry.data.affected_rows, 1);

      const checkAfterDry = await client.call('sql.query', { db, sql: 'SELECT name FROM users WHERE id=1' });
      assert.equal(checkAfterDry.data.rows[0].name, 'Alice');

      const dump = await client.call('sql.dump', { db, tables: ['users'] });
      assert.equal(dump.ok, true);
      assert.match(dump.data.sql, /CREATE TABLE/);
      assert.match(dump.data.sql, /INSERT INTO/);

      const imp = await client.call('sql.import', {
        db,
        sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, title TEXT); INSERT INTO items (title) VALUES ('Widget');",
      });
      assert.equal(imp.ok, true);
      assert.equal(imp.data.executed, 2);
    });

    // 10. Logs, Audit Chain Verification & Tamper Detection + HTTP Probe
    await test('10a. Logs redact secrets, HTTP probe checks local site & audit hash chain verifies', async () => {
      const logs = await client.call('logs.discover');
      assert.equal(logs.ok, true);
      assert.ok(logs.data.logs.some((l) => l.path === 'error_log'));

      const tail = await client.call('logs.tail', { path: 'error_log', lines: 5 });
      assert.equal(tail.ok, true);
      const joined = tail.data.lines.join('\n');
      assert.doesNotMatch(joined, /778899|secret_39/);
      assert.match(joined, /\[REDACTED\]/);

      // Use a lightweight secondary HTTP server because `php -S` is single-threaded
      const probeTarget = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('Hello AgentBridge Probe Target');
      });
      await new Promise((r) => probeTarget.listen(0, '127.0.0.1', r));
      const probePort = probeTarget.address().port;
      try {
        const probe = await client.call('ops.http_probe', { url: `http://127.0.0.1:${probePort}/index.php` });
        assert.equal(probe.ok, true);
        assert.equal(probe.data.status, 200);
        assert.match(probe.data.body_preview, /Hello AgentBridge Probe Target/);
      } finally {
        probeTarget.close();
      }

      const av = await client.call('ops.audit_verify');
      assert.equal(av.ok, true);
      assert.equal(av.data.valid, true);
      assert.ok(av.data.entries_checked >= 10);
    });

    // 10b. Live TOTP 2FA Server Instance
    await test('10b. TOTP 2FA enforces valid 6-digit code & blocks replay', async () => {
      totpPacked = packServerBundle({
        url: `${baseUrl}/.bridge-totp/index.php`,
        profile: 'totp_test',
        outDir: webRoot,
        configDir,
        projectDir: localProject,
        folderName: '.bridge-totp',
        rootOffset: '..',
        enableTotp: true,
        createZip: false,
      });
      const tp = getProfile(configDir, 'totp_test');
      const tc = new BridgeClient(tp);
      const noCode = await tc.call('fs.write', { path: 't.txt', content: 'hi' });
      assert.equal(noCode.ok, false);
      assert.equal(noCode.error, 'totp_required');

      const code = computeTotpCode(totpPacked.totpSecret);
      const okWrite = await tc.call('fs.write', { path: 't.txt', content: 'hi' }, { totp: code });
      assert.equal(okWrite.ok, true);

      const replayed = await tc.call('fs.write', { path: 't2.txt', content: 'hi' }, { totp: code });
      assert.equal(replayed.ok, false);
      assert.equal(replayed.error, 'totp_replayed');
    });

    // 10c. Instant Mid-Session Key Revocation
    await test('10c. Removing key from _vault/authorized_keys revokes active session immediately', async () => {
      const authPath = path.join(packed.bundleDir, '_vault', 'authorized_keys');
      fs.writeFileSync(authPath, '# revoked\n');
      const res = await client.call('auth.whoami');
      assert.equal(res.ok, false);
      assert.equal(res.error, 'key_revoked');

      // Restore authorized_keys for MCP test
      fs.writeFileSync(authPath, `${packed.clientFingerprint ? '' : ''}${fs.readFileSync(profile.pubFile, 'utf8')}\n`);
    });

    // 10d. Audit tamper detection
    await test('10d. Modifying audit.jsonl breaks hash chain detection', async () => {
      const auditFile = path.join(packed.bundleDir, '_vault', 'storage', 'audit.jsonl');
      const lines = fs.readFileSync(auditFile, 'utf8').trim().split('\n');
      lines[0] = lines[0].replace('"ok":true', '"ok":false');
      fs.writeFileSync(auditFile, lines.join('\n') + '\n');

      const av = await client.call('ops.audit_verify');
      assert.equal(av.ok, true);
      assert.equal(av.data.valid, false);
    });

    // 11. Live MCP Stdio Server E2E Test
    await test('11. MCP stdio server initializes, lists 12 tools & executes live RPC tools', async () => {
      const mcp = spawn(process.execPath, [path.join(REPO_ROOT, 'bin', 'mcp-server.mjs')], {
        cwd: localProject,
        env: { ...process.env, AGENT_BRIDGE_HOME: configDir, AGENT_BRIDGE_PROFILE: 'main' },
        stdio: ['pipe', 'pipe', 'pipe'],
      });

      const pending = new Map();
      let buf = '';
      mcp.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        while (buf.includes('\n')) {
          const idx = buf.indexOf('\n');
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          if (pending.has(msg.id)) {
            const resolve = pending.get(msg.id);
            pending.delete(msg.id);
            resolve(msg);
          }
        }
      });

      const rpc = (id, method, params = {}) => new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`MCP timeout on ${method}`)), 10000);
        pending.set(id, (msg) => {
          clearTimeout(timer);
          resolve(msg);
        });
        mcp.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
      });

      try {
        const init = await rpc(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } });
        assert.equal(init.result.serverInfo.name, 'agent-bridge-mcp');

        const list = await rpc(2, 'tools/list');
        assert.equal(list.result.tools.length, 12);

        const health = await rpc(3, 'tools/call', { name: 'bridge_health', arguments: {} });
        assert.equal(health.result.isError, false);
        const healthJson = JSON.parse(health.result.content[0].text);
        assert.equal(healthJson.ok, true);
        assert.equal(healthJson.data.protocol, 'ssh_plus_v2');

        const sqlCall = await rpc(4, 'tools/call', {
          name: 'bridge_sql',
          arguments: { action: 'query', db: 'sqlite:database/app.sqlite', sql: 'SELECT name FROM users WHERE id=2' },
        });
        const sqlJson = JSON.parse(sqlCall.result.content[0].text);
        assert.equal(sqlJson.data.rows[0].name, 'Bob');

        const execCall = await rpc(5, 'tools/call', {
          name: 'bridge_exec',
          arguments: { mode: 'php', code: 'echo "MCP_PHP_OK";' },
        });
        const execJson = JSON.parse(execCall.result.content[0].text);
        assert.equal(execJson.data.output, 'MCP_PHP_OK');
      } finally {
        mcp.kill();
      }
    });

    // 12. Portable Skill Installer Test
    await test('12. Skill installer deploys standalone workspace skill & runtime', () => {
      const targetWs = path.join(tmpBase, 'other_workspace');
      const res = installSkillOrPlugin({ targetWorkspace: targetWs });
      assert.equal(res.ok, true);
      const skillDir = path.join(targetWs, '.agents', 'skills', 'agent-bridge');
      assert.ok(fs.existsSync(path.join(skillDir, 'SKILL.md')));
      assert.ok(fs.existsSync(path.join(skillDir, 'runtime', 'bin', 'agent-bridge.mjs')));
      assert.ok(fs.existsSync(path.join(skillDir, 'runtime', 'server-template', 'agent-bridge', 'core', 'AgentBridgeEngine.php')));
      const helpRun = spawnSync(process.execPath, [path.join(skillDir, 'runtime', 'bin', 'agent-bridge.mjs'), '--help'], { encoding: 'utf8' });
      assert.equal(helpRun.status, 0);
      assert.match(helpRun.stdout, /AgentBridge SSH\+ v2/);
    });
  } finally {
    phpProc.kill();
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }

  console.log(`\nSummary: ${passed} passed, ${failed} failed.`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error('FATAL:', err);
  process.exit(1);
});
