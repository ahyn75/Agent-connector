#!/usr/bin/env node
/**
 * AgentBridge SSH+ v2 — Cross-Platform CLI & Interactive Shell
 * Zero external dependencies. Requires Node.js >= 18.
 */

import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { BridgeClient } from '../lib/client.mjs';
import {
  findConfigDir,
  getProfile,
  loadConfig,
  saveConfig,
} from '../lib/config-store.mjs';
import {
  encryptPrivateKeyContainer,
  generateKeypair,
  generateTotpSecret,
  makeOtpAuthUri,
} from '../lib/crypto-sshplus.mjs';
import { installSkillOrPlugin, packServerBundle } from '../lib/packager.mjs';

function parseArgs(raw) {
  const flags = {};
  const positionals = [];
  for (const tok of raw) {
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq !== -1) {
        flags[tok.slice(2, eq).toLowerCase()] = tok.slice(eq + 1);
      } else {
        flags[tok.slice(2).toLowerCase()] = true;
      }
    } else {
      positionals.push(tok);
    }
  }
  return { flags, positionals };
}

function outJson(data) {
  process.stdout.write(JSON.stringify(data, null, 2) + '\n');
}

function fail(msg, code = 1) {
  process.stderr.write(`ERROR: ${msg}\n`);
  process.exit(code);
}

function printHelp() {
  process.stdout.write(`AgentBridge SSH+ v2 — Universal Shared-Hosting Bridge

Usage:
  agent-bridge <command> [args...] [--profile=name] [--totp=123456] [--passphrase=...]

Provisioning & Setup:
  pack --url=<https://site.com/agent-bridge> [--profile=default] [--stealth] [--totp] [--out=./dist]
                                 Generate drop-in upload folder + .zip + pinned keys
  install --target=<dir>         Install portable Agent Skill into a workspace
  install --global-antigravity   Install full Antigravity plugin + MCP server
  profile list|use|show|remove   Manage named remote server profiles
  keygen [--algo=p256|p384|ed25519|rsa] [--name=...] [--passphrase=...] [--force]
  pubkey                         Show local OpenSSH public key & fingerprint
  totp-keygen                    Generate RFC 6238 TOTP secret & otpauth URI

Session & Security:
  login | whoami | rekey | logout
  health | phpinfo | env | openapi
  audit [lines] | audit-verify   Tamper-evident hash-chained audit log

Filesystem & Chunked Transfer:
  ls [path] | tree [path] [depth] | stat <path>
  read <path> [start] [end]
  search <query> [path] [--regex] [--context=2]
  write <remote_path> <local_file>
  patch <remote_path> --target="..." --replace="..." [--dry-run]
  mkdir <path> | mv <from> <to> | cp <from> <to> | rm <path> [--recursive]
  upload <local_path> [remote_path]       Chunked binary-safe upload
  download <remote_path> [local_path]     Chunked binary-safe download

Archives, Sync & Atomic Releases:
  zip <remote_zip> <path...> | unzip <remote_zip> [dest] | unzip-list <remote_zip>
  turbo-deploy <local_dir> [remote_dest]  Zip locally, chunk-upload & extract remotely
  diff [subdir]
  deploy <rel_path1> [rel_path2...]       Atomic multi-file batch deploy (1 release ID)
  releases | rollback-release <release_id>
  backups [path] | rollback <backup_id>
  maintenance <on|off|status>
  probe <url>

Shell & PHP Runtime:
  capabilities
  exec "<shell_command>" [--cwd=...]
  php "<php_code>"
  shell                                   Interactive SSH-like REPL

SQL Studio (auto-discovers .env, wp-config.php, data/config.php, *.sqlite):
  dbs | tables [db] | describe <table> [db]
  sql "<SELECT ...>" [db]
  sql-exec "<DML/DDL ...>" [--dry-run] [db]
  db-dump [out.sql] [--tables=a,b] [db]
  db-import <local.sql> [db]

Logs & Raw RPC:
  logs | tail <log_path> [lines] [--contains=...] [--regex=...]
  call <action> [json_params]
`);
}

async function runInteractiveShell(client) {
  let cwd = '';
  process.stdout.write(`AgentBridge SSH+ v2 Interactive Shell (${client.profile.remoteUrl})\nType 'exit' to quit, 'help' for built-ins.\n\n`);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: 'bridge:/> ' });
  rl.prompt();

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      rl.prompt();
      return;
    }
    if (trimmed === 'exit' || trimmed === 'quit') {
      rl.close();
      return;
    }
    try {
      if (trimmed === 'help') {
        process.stdout.write('Built-ins: cd <dir>, ls [dir], cat <file>, tail <log> [n], sql <query>, php <code>, whoami, health, exit\nAnything else executes via shell.exec.\n');
      } else if (trimmed.startsWith('cd ')) {
        const next = trimmed.slice(3).trim();
        cwd = (next === '/' || next === '~' || next === '') ? '' : next.replace(/^\/+|\/+$/g, '');
        rl.setPrompt(`bridge:/${cwd}> `);
      } else if (trimmed === 'ls' || trimmed.startsWith('ls ')) {
        const r = await client.call('fs.list', { path: trimmed.slice(2).trim() || cwd });
        if (r.ok) {
          for (const e of r.data.entries) process.stdout.write(`${e.type === 'dir' ? 'd' : '-'} ${e.perms || '----'} ${String(e.size).padStart(9)} ${e.name}\n`);
        } else outJson(r);
      } else if (trimmed.startsWith('cat ')) {
        const r = await client.call('fs.read', { path: trimmed.slice(4).trim() });
        if (r.ok) process.stdout.write(r.data.content + (r.data.content.endsWith('\n') ? '' : '\n'));
        else outJson(r);
      } else if (trimmed.startsWith('tail ')) {
        const parts = trimmed.slice(5).trim().split(/\s+/);
        const r = await client.call('logs.tail', { path: parts[0], lines: Number(parts[1] || 50) });
        if (r.ok) process.stdout.write(r.data.lines.join('\n') + '\n');
        else outJson(r);
      } else if (trimmed.startsWith('sql ')) {
        const r = await client.call('sql.query', { sql: trimmed.slice(4).trim() });
        outJson(r.ok ? r.data : r);
      } else if (trimmed.startsWith('php ')) {
        const r = await client.call('php.run', { code: trimmed.slice(4).trim(), cwd });
        if (r.ok) {
          if (r.data.output) process.stdout.write(r.data.output + '\n');
          if (r.data.return_value !== null && r.data.return_value !== undefined) outJson(r.data.return_value);
          if (r.data.error) outJson(r.data.error);
        } else outJson(r);
      } else if (trimmed === 'whoami' || trimmed === 'health') {
        const r = await client.call(trimmed === 'whoami' ? 'auth.whoami' : 'diag.health', {});
        outJson(r.ok ? r.data : r);
      } else {
        const r = await client.call('shell.exec', { command: trimmed, cwd });
        if (r.ok) {
          if (r.data.stdout) process.stdout.write(r.data.stdout + (r.data.stdout.endsWith('\n') ? '' : '\n'));
          if (r.data.stderr) process.stderr.write(r.data.stderr + (r.data.stderr.endsWith('\n') ? '' : '\n'));
        } else outJson(r);
      }
    } catch (err) {
      process.stderr.write(`ERROR: ${err.message}\n`);
    }
    rl.prompt();
  });
}

async function main() {
  const { flags, positionals } = parseArgs(process.argv.slice(2));
  const cmd = positionals[0] || '--help';
  const args = positionals.slice(1);

  if (flags.help || ['--help', '-h', 'help'].includes(cmd)) {
    printHelp();
    return;
  }

  const profileFlag = typeof flags.profile === 'string' ? flags.profile : null;
  const configDir = findConfigDir(process.cwd(), { createProjectLocal: cmd === 'pack' || cmd === 'keygen' });

  // Offline / setup commands
  if (cmd === 'pack') {
    const res = packServerBundle({
      url: typeof flags.url === 'string' ? flags.url : '',
      profile: profileFlag || 'default',
      outDir: typeof flags.out === 'string' ? flags.out : path.join(process.cwd(), 'dist'),
      configDir,
      projectDir: process.cwd(),
      folderName: typeof flags['folder-name'] === 'string' ? flags['folder-name'] : undefined,
      rootOffset: typeof flags['root-offset'] === 'string' ? flags['root-offset'] : undefined,
      stealth: Boolean(flags.stealth),
      algo: typeof flags.algo === 'string' ? flags.algo : 'p256',
      passphrase: typeof flags.passphrase === 'string' ? flags.passphrase : '',
      scopes: typeof flags.scopes === 'string' ? flags.scopes : undefined,
      enableTotp: Boolean(flags.totp),
      keyJail: typeof flags.jail === 'string' ? flags.jail : '',
      keyFrom: typeof flags.from === 'string' ? flags.from : '',
      keyExpires: typeof flags.expires === 'string' ? flags.expires : '',
      requireStagingBeforeProd: Boolean(flags['require-staging']),
      createZip: flags['no-zip'] ? false : true,
    });
    outJson(res);
    return;
  }

  if (cmd === 'install') {
    const res = installSkillOrPlugin({
      targetWorkspace: typeof flags.target === 'string' ? flags.target : null,
      globalAntigravity: Boolean(flags['global-antigravity']),
    });
    outJson(res);
    return;
  }

  if (cmd === 'profile') {
    const sub = args[0] || 'list';
    const cfg = loadConfig(configDir);
    if (sub === 'list') {
      outJson({ ok: true, configDir, activeProfile: cfg.activeProfile, profiles: Object.keys(cfg.profiles) });
    } else if (sub === 'use' && args[1]) {
      if (!cfg.profiles[args[1]]) fail(`Unknown profile: ${args[1]}`);
      cfg.activeProfile = args[1];
      saveConfig(configDir, cfg);
      outJson({ ok: true, activeProfile: args[1] });
    } else if (sub === 'show') {
      const p = getProfile(configDir, args[1] || profileFlag);
      outJson({ ok: true, profile: { ...p, knockToken: p.knockToken ? '[SET]' : '' } });
    } else if (sub === 'remove' && args[1]) {
      delete cfg.profiles[args[1]];
      if (cfg.activeProfile === args[1]) cfg.activeProfile = Object.keys(cfg.profiles)[0] || 'default';
      saveConfig(configDir, cfg);
      outJson({ ok: true, removed: args[1] });
    } else {
      fail('Usage: profile list|use <name>|show [name]|remove <name>', 2);
    }
    return;
  }

  if (cmd === 'totp-keygen') {
    const secret = generateTotpSecret(20);
    outJson({ ok: true, secret_base32: secret, otpauth_uri: makeOtpAuthUri(secret, flags.issuer || 'AgentBridge', flags.account || 'admin') });
    return;
  }

  const profile = getProfile(configDir, profileFlag);

  if (cmd === 'keygen') {
    if (fs.existsSync(profile.keyFile) && !flags.force) {
      fail(`Key already exists at ${profile.keyFile}. Pass --force to overwrite.`);
    }
    const kp = generateKeypair(typeof flags.algo === 'string' ? flags.algo : 'p256', typeof flags.name === 'string' ? flags.name : `agentbridge-${profile.name}`);
    fs.mkdirSync(path.dirname(profile.keyFile), { recursive: true, mode: 0o700 });
    fs.writeFileSync(profile.keyFile, encryptPrivateKeyContainer(kp, typeof flags.passphrase === 'string' ? flags.passphrase : ''), { mode: 0o600 });
    fs.writeFileSync(profile.pubFile, kp.publicOpenssh + '\n', 'utf8');
    outJson({ ok: true, keyFile: profile.keyFile, algo: kp.algo, fingerprint: kp.fingerprint, public_openssh: kp.publicOpenssh });
    return;
  }

  if (cmd === 'pubkey') {
    if (!fs.existsSync(profile.keyFile)) fail(`No key found at ${profile.keyFile}`);
    const data = JSON.parse(fs.readFileSync(profile.keyFile, 'utf8'));
    outJson({ ok: true, algo: data.algo, fingerprint: data.fingerprint, encrypted: Boolean(data.encrypted), public_openssh: data.public_openssh });
    return;
  }

  const client = new BridgeClient(profile, {
    trustNewHostKey: Boolean(flags['trust-new-host-key']),
    totp: typeof flags.totp === 'string' ? flags.totp : undefined,
    passphrase: typeof flags.passphrase === 'string' ? flags.passphrase : undefined,
  });

  switch (cmd) {
    case 'login':
      outJson({ ok: true, data: await client.handshake() });
      break;
    case 'whoami':
      outJson(await client.call('auth.whoami'));
      break;
    case 'rekey':
      outJson(await client.rekey());
      break;
    case 'logout':
      outJson(await client.logout());
      break;
    case 'health':
      outJson(await client.call('diag.health'));
      break;
    case 'phpinfo':
      outJson(await client.call('diag.phpinfo'));
      break;
    case 'env':
      outJson(await client.call('diag.env'));
      break;
    case 'openapi':
      outJson(await client.call('diag.openapi'));
      break;
    case 'audit':
      outJson(await client.call('ops.audit_tail', { lines: Number(args[0] || 50) }));
      break;
    case 'audit-verify':
      outJson(await client.call('ops.audit_verify'));
      break;
    case 'logs':
      outJson(await client.call('logs.discover'));
      break;
    case 'tail':
      outJson(await client.call('logs.tail', {
        path: args[0] || 'error_log',
        lines: Number(args[1] || 100),
        contains: typeof flags.contains === 'string' ? flags.contains : '',
        regex: typeof flags.regex === 'string' ? flags.regex : '',
      }));
      break;
    case 'ls':
      outJson(await client.call('fs.list', { path: args[0] || '' }));
      break;
    case 'tree':
      outJson(await client.call('fs.tree', { path: args[0] || '', max_depth: Number(args[1] || 4) }));
      break;
    case 'stat':
      outJson(await client.call('fs.stat', { path: args[0] || '' }));
      break;
    case 'read':
      outJson(await client.call('fs.read', {
        path: args[0] || '',
        ...(args[1] ? { start_line: Number(args[1]) } : {}),
        ...(args[2] ? { end_line: Number(args[2]) } : {}),
      }));
      break;
    case 'search':
      outJson(await client.call('fs.search', {
        query: args[0] || '',
        path: args[1] || '',
        is_regex: Boolean(flags.regex),
        context_lines: Number(flags.context || 0),
      }));
      break;
    case 'write':
      if (!args[0] || !args[1]) fail('Usage: write <remote_path> <local_file>', 2);
      outJson(await client.uploadFile(args[1], args[0]));
      break;
    case 'patch':
      if (!args[0] || typeof flags.target !== 'string') fail('Usage: patch <remote_path> --target="..." --replace="..." [--dry-run]', 2);
      outJson(await client.call('fs.patch', {
        path: args[0],
        edits: [{ target: flags.target, replacement: typeof flags.replace === 'string' ? flags.replace : '' }],
        dry_run: Boolean(flags['dry-run']),
      }));
      break;
    case 'mkdir':
      outJson(await client.call('fs.mkdir', { path: args[0] || '' }));
      break;
    case 'mv':
      outJson(await client.call('fs.move', { from: args[0] || '', to: args[1] || '', overwrite: Boolean(flags.force) }));
      break;
    case 'cp':
      outJson(await client.call('fs.copy', { from: args[0] || '', to: args[1] || '', overwrite: Boolean(flags.force) }));
      break;
    case 'rm':
      outJson(await client.call('fs.delete', { path: args[0] || '', recursive: Boolean(flags.recursive) }));
      break;
    case 'upload':
      if (!args[0]) fail('Usage: upload <local_path> [remote_path]', 2);
      outJson(await client.uploadFile(args[0], args[1] || path.basename(args[0])));
      break;
    case 'download':
      if (!args[0]) fail('Usage: download <remote_path> [local_path]', 2);
      outJson(await client.downloadFile(args[0], args[1] || path.basename(args[0])));
      break;
    case 'zip':
      if (args.length < 2) fail('Usage: zip <remote_zip> <remote_path...>', 2);
      outJson(await client.call('archive.zip', { output: args[0], paths: args.slice(1) }));
      break;
    case 'unzip':
      if (!args[0]) fail('Usage: unzip <remote_zip> [remote_dest]', 2);
      outJson(await client.call('archive.unzip', { path: args[0], destination: args[1] || '', delete_after: Boolean(flags['delete-after']) }));
      break;
    case 'unzip-list':
      outJson(await client.call('archive.list', { path: args[0] || '' }));
      break;
    case 'turbo-deploy':
      if (!args[0]) fail('Usage: turbo-deploy <local_dir> [remote_dest]', 2);
      outJson(await client.turboDeployDir(args[0], args[1] || ''));
      break;
    case 'diff':
      outJson(await client.diff(args[0] || ''));
      break;
    case 'deploy': {
      if (args.length === 0) fail('Usage: deploy <rel_path1> [rel_path2...]', 2);
      const writes = args.map((rel) => {
        const clean = rel.replace(/\\/g, '/').replace(/^\/+/, '');
        const abs = path.join(profile.projectRootLocal, clean);
        if (!fs.existsSync(abs)) throw new Error(`Local file not found: ${abs}`);
        return { path: clean, content: fs.readFileSync(abs).toString('base64'), encoding: 'base64', validate_php: true };
      });
      outJson(await client.call('deploy.batch', { label: typeof flags.label === 'string' ? flags.label : 'cli-deploy', writes }));
      break;
    }
    case 'releases':
      outJson(await client.call('deploy.releases'));
      break;
    case 'rollback-release':
      outJson(await client.call('deploy.rollback_release', { release_id: args[0] || '' }));
      break;
    case 'backups':
      outJson(await client.call('fs.backups', args[0] ? { path: args[0] } : {}));
      break;
    case 'rollback':
      outJson(await client.call('fs.rollback', { backup_id: args[0] || '' }));
      break;
    case 'maintenance':
      outJson(await client.call('ops.maintenance', { state: args[0] || 'status', message: typeof flags.message === 'string' ? flags.message : undefined }));
      break;
    case 'probe':
      outJson(await client.call('ops.http_probe', { url: args[0] || '' }));
      break;
    case 'capabilities':
      outJson(await client.call('shell.capabilities'));
      break;
    case 'exec':
      outJson(await client.call('shell.exec', { command: args[0] || '', cwd: typeof flags.cwd === 'string' ? flags.cwd : '' }));
      break;
    case 'php':
      outJson(await client.call('php.run', { code: args[0] || '', cwd: typeof flags.cwd === 'string' ? flags.cwd : '' }));
      break;
    case 'shell':
      await runInteractiveShell(client);
      break;
    case 'dbs':
      outJson(await client.call('sql.connections'));
      break;
    case 'tables':
      outJson(await client.call('sql.tables', { db: args[0] || 'default' }));
      break;
    case 'describe':
      outJson(await client.call('sql.describe', { table: args[0] || '', db: args[1] || 'default' }));
      break;
    case 'sql':
      outJson(await client.call('sql.query', { sql: args[0] || '', db: args[1] || 'default' }));
      break;
    case 'sql-exec':
      outJson(await client.call('sql.execute', { sql: args[0] || '', dry_run: Boolean(flags['dry-run']), db: args[1] || 'default' }));
      break;
    case 'db-dump': {
      const tables = typeof flags.tables === 'string' ? flags.tables.split(',').map((t) => t.trim()).filter(Boolean) : undefined;
      const r = await client.call('sql.dump', { db: args[1] || 'default', tables });
      if (r.ok && args[0]) {
        fs.writeFileSync(args[0], r.data.sql || '', 'utf8');
        outJson({ ok: true, savedTo: args[0], bytes: r.data.bytes, rows_dumped: r.data.rows_dumped, tables: r.data.tables });
      } else {
        outJson(r);
      }
      break;
    }
    case 'db-import': {
      if (!args[0] || !fs.existsSync(args[0])) fail('Usage: db-import <local.sql> [db]', 2);
      outJson(await client.call('sql.import', { sql: fs.readFileSync(args[0], 'utf8'), db: args[1] || 'default' }));
      break;
    }
    case 'call': {
      const action = args[0] || '';
      const params = args[1] ? JSON.parse(args[1]) : {};
      outJson(await client.call(action, params));
      break;
    }
    default:
      fail(`Unknown command: ${cmd}. Run with --help for usage.`, 2);
  }
}

main().catch((err) => {
  fail(err?.message || String(err));
});
