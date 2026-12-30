#!/usr/bin/env node
/**
 * AgentBridge SSH+ v2 — Native Zero-Dependency Stdio MCP Server
 *
 * Auto-detects newline-delimited JSON-RPC (MCP 2025+) AND Content-Length framing (LSP/MCP 2024).
 * Exposes 12 high-level remote server tools directly to Antigravity, Claude Code, Cursor, etc.
 */

import fs from 'node:fs';
import { BridgeClient } from '../lib/client.mjs';
import { findConfigDir, getProfile, loadConfig, saveConfig } from '../lib/config-store.mjs';
import { packServerBundle } from '../lib/packager.mjs';

const SERVER_INFO = { name: 'agent-bridge-mcp', version: '2.0.0' };
const PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'];

const TOOLS = [
  {
    name: 'bridge_pack_server',
    description: 'Generate a self-contained drop-in PHP server folder + ready-to-upload .zip with pre-baked SSH+ v2 keys, Host Key pinning, stealth 404 knock token, and optional TOTP 2FA.',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: 'Public URL where the bridge folder will live (e.g. https://example.com/agent-bridge).' },
        profile: { type: 'string', description: 'Profile name (default: default).' },
        outDir: { type: 'string', description: 'Output directory (default: ./dist).' },
        stealth: { type: 'boolean', description: 'Randomize folder name to .bridge-<hex>.' },
        totp: { type: 'boolean', description: 'Enable RFC 6238 TOTP 2FA on mutations.' },
        scopes: { type: 'string', description: 'Comma-separated permission scopes.' },
      },
    },
  },
  {
    name: 'bridge_profiles',
    description: 'List configured remote server profiles, switch the active profile, or inspect the active identity (auth.whoami).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'use', 'whoami'], default: 'list' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_health',
    description: 'Check remote PHP health, extensions, zip engine, database auto-discovery, shell capabilities, and SSH+ v2 auth status.',
    inputSchema: {
      type: 'object',
      properties: { profile: { type: 'string' } },
    },
  },
  {
    name: 'bridge_fs_explore',
    description: 'Explore remote server filesystem: list directory, render tree, stat paths, or search text/regex with context lines.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['list', 'tree', 'stat', 'search'] },
        path: { type: 'string' },
        query: { type: 'string' },
        is_regex: { type: 'boolean' },
        context_lines: { type: 'number' },
        max_depth: { type: 'number' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_fs_read',
    description: 'Read a remote file (full, line range, or base64) or chunk-download it to a local path.',
    inputSchema: {
      type: 'object',
      required: ['path'],
      properties: {
        path: { type: 'string' },
        start_line: { type: 'number' },
        end_line: { type: 'number' },
        local_dest: { type: 'string', description: 'Optional local destination path for chunked binary-safe download.' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_fs_write',
    description: 'Write, mkdir, move, copy, delete (supports recursive), or chunk-upload a local file to the remote server.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['write', 'upload', 'mkdir', 'move', 'copy', 'delete'] },
        path: { type: 'string' },
        local_src: { type: 'string' },
        content: { type: 'string' },
        from: { type: 'string' },
        to: { type: 'string' },
        recursive: { type: 'boolean' },
        overwrite: { type: 'boolean' },
        validate_php: { type: 'boolean' },
        totp: { type: 'string' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_fs_patch',
    description: 'Apply atomic targeted text replacements on a remote file with optional dry_run diff preview and PHP syntax validation.',
    inputSchema: {
      type: 'object',
      required: ['path', 'edits'],
      properties: {
        path: { type: 'string' },
        edits: {
          type: 'array',
          items: {
            type: 'object',
            required: ['target', 'replacement'],
            properties: {
              target: { type: 'string' },
              replacement: { type: 'string' },
              allow_multiple: { type: 'boolean' },
            },
          },
        },
        dry_run: { type: 'boolean' },
        totp: { type: 'string' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_deploy_sync',
    description: 'Diff local vs remote, deploy an atomic multi-file batch release, list releases/backups, or roll back a file or full release.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['diff', 'batch', 'releases', 'rollback_release', 'backups', 'rollback'] },
        subdir: { type: 'string' },
        label: { type: 'string' },
        writes: { type: 'array', items: { type: 'object' } },
        patches: { type: 'array', items: { type: 'object' } },
        deletes: { type: 'array', items: { type: 'string' } },
        release_id: { type: 'string' },
        backup_id: { type: 'string' },
        path: { type: 'string' },
        totp: { type: 'string' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_archive',
    description: 'Create/list/extract ZIP archives remotely (works even without ext-zip via pure-PHP engine) or turbo-deploy a local directory.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['zip', 'unzip', 'list', 'turbo_deploy'] },
        path: { type: 'string' },
        output: { type: 'string' },
        paths: { type: 'array', items: { type: 'string' } },
        destination: { type: 'string' },
        local_dir: { type: 'string' },
        delete_after: { type: 'boolean' },
        totp: { type: 'string' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_exec',
    description: 'Execute a shell command (shell.exec) or run PHP code directly in-process (php.run, works even when cPanel disables exec/proc_open).',
    inputSchema: {
      type: 'object',
      required: ['mode'],
      properties: {
        mode: { type: 'string', enum: ['shell', 'php', 'capabilities'] },
        command: { type: 'string' },
        code: { type: 'string' },
        cwd: { type: 'string' },
        timeout: { type: 'number' },
        totp: { type: 'string' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_sql',
    description: 'Auto-discovering SQL Studio (.env, wp-config.php, data/config.php, *.sqlite): list connections/tables, describe, query (read-only), execute (with dry_run), dump, or import.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['connections', 'tables', 'describe', 'query', 'execute', 'dump', 'import'] },
        db: { type: 'string' },
        table: { type: 'string' },
        tables: { type: 'array', items: { type: 'string' } },
        sql: { type: 'string' },
        params: { type: 'array' },
        dry_run: { type: 'boolean' },
        max_rows: { type: 'number' },
        totp: { type: 'string' },
        profile: { type: 'string' },
      },
    },
  },
  {
    name: 'bridge_logs_ops',
    description: 'Discover/tail error logs, probe URLs server-side, reset OPcache, toggle maintenance mode, or verify the tamper-evident hash-chained audit log.',
    inputSchema: {
      type: 'object',
      required: ['action'],
      properties: {
        action: { type: 'string', enum: ['logs_discover', 'logs_tail', 'http_probe', 'opcache_reset', 'maintenance', 'audit_tail', 'audit_verify'] },
        path: { type: 'string' },
        lines: { type: 'number' },
        contains: { type: 'string' },
        regex: { type: 'string' },
        url: { type: 'string' },
        state: { type: 'string', enum: ['on', 'off', 'status'] },
        message: { type: 'string' },
        profile: { type: 'string' },
      },
    },
  },
];

function getClient(profileName, totp) {
  const configDir = findConfigDir(process.cwd());
  const profile = getProfile(configDir, profileName || null);
  return new BridgeClient(profile, { totp });
}

async function handleToolCall(name, args = {}) {
  const configDir = findConfigDir(process.cwd(), { createProjectLocal: name === 'bridge_pack_server' });

  switch (name) {
    case 'bridge_pack_server':
      return packServerBundle({
        url: args.url,
        profile: args.profile || 'default',
        outDir: args.outDir || undefined,
        configDir,
        projectDir: process.cwd(),
        stealth: Boolean(args.stealth),
        enableTotp: Boolean(args.totp),
        scopes: args.scopes || undefined,
      });

    case 'bridge_profiles': {
      const action = args.action || 'list';
      if (action === 'list') {
        const cfg = loadConfig(configDir);
        return { ok: true, configDir, activeProfile: cfg.activeProfile, profiles: Object.keys(cfg.profiles) };
      }
      if (action === 'use' && args.profile) {
        const cfg = loadConfig(configDir);
        if (!cfg.profiles[args.profile]) throw new Error(`Profile not found: ${args.profile}`);
        cfg.activeProfile = args.profile;
        saveConfig(configDir, cfg);
        return { ok: true, activeProfile: args.profile };
      }
      return getClient(args.profile).call('auth.whoami');
    }

    case 'bridge_health':
      return getClient(args.profile).call('diag.health');

    case 'bridge_fs_explore': {
      const c = getClient(args.profile);
      if (args.action === 'list') return c.call('fs.list', { path: args.path || '' });
      if (args.action === 'tree') return c.call('fs.tree', { path: args.path || '', max_depth: args.max_depth || 4 });
      if (args.action === 'stat') return c.call('fs.stat', { path: args.path || '' });
      return c.call('fs.search', { query: args.query || '', path: args.path || '', is_regex: Boolean(args.is_regex), context_lines: args.context_lines || 0 });
    }

    case 'bridge_fs_read': {
      const c = getClient(args.profile);
      if (args.local_dest) return c.downloadFile(args.path, args.local_dest);
      return c.call('fs.read', {
        path: args.path,
        ...(args.start_line ? { start_line: args.start_line } : {}),
        ...(args.end_line ? { end_line: args.end_line } : {}),
      });
    }

    case 'bridge_fs_write': {
      const c = getClient(args.profile, args.totp);
      if (args.action === 'upload') return c.uploadFile(args.local_src, args.path);
      if (args.action === 'write') return c.call('fs.write', { path: args.path, content: args.content ?? '', validate_php: args.validate_php ?? true });
      if (args.action === 'mkdir') return c.call('fs.mkdir', { path: args.path });
      if (args.action === 'move') return c.call('fs.move', { from: args.from, to: args.to, overwrite: Boolean(args.overwrite) });
      if (args.action === 'copy') return c.call('fs.copy', { from: args.from, to: args.to, overwrite: Boolean(args.overwrite) });
      return c.call('fs.delete', { path: args.path, recursive: Boolean(args.recursive) });
    }

    case 'bridge_fs_patch':
      return getClient(args.profile, args.totp).call('fs.patch', {
        path: args.path,
        edits: args.edits,
        dry_run: Boolean(args.dry_run),
      });

    case 'bridge_deploy_sync': {
      const c = getClient(args.profile, args.totp);
      if (args.action === 'diff') return c.diff(args.subdir || '');
      if (args.action === 'batch') return c.call('deploy.batch', { label: args.label || 'mcp-deploy', writes: args.writes || [], patches: args.patches || [], deletes: args.deletes || [] });
      if (args.action === 'releases') return c.call('deploy.releases');
      if (args.action === 'rollback_release') return c.call('deploy.rollback_release', { release_id: args.release_id });
      if (args.action === 'backups') return c.call('fs.backups', args.path ? { path: args.path } : {});
      return c.call('fs.rollback', { backup_id: args.backup_id });
    }

    case 'bridge_archive': {
      const c = getClient(args.profile, args.totp);
      if (args.action === 'zip') return c.call('archive.zip', { output: args.output, paths: args.paths || [] });
      if (args.action === 'unzip') return c.call('archive.unzip', { path: args.path, destination: args.destination || '', delete_after: Boolean(args.delete_after) });
      if (args.action === 'list') return c.call('archive.list', { path: args.path });
      return c.turboDeployDir(args.local_dir, args.destination || '');
    }

    case 'bridge_exec': {
      const c = getClient(args.profile, args.totp);
      if (args.mode === 'capabilities') return c.call('shell.capabilities');
      if (args.mode === 'php') return c.call('php.run', { code: args.code || '', cwd: args.cwd || '' });
      return c.call('shell.exec', { command: args.command || '', cwd: args.cwd || '', timeout: args.timeout || 30 });
    }

    case 'bridge_sql': {
      const c = getClient(args.profile, args.totp);
      const db = args.db || 'default';
      if (args.action === 'connections') return c.call('sql.connections');
      if (args.action === 'tables') return c.call('sql.tables', { db });
      if (args.action === 'describe') return c.call('sql.describe', { db, table: args.table });
      if (args.action === 'query') return c.call('sql.query', { db, sql: args.sql, params: args.params || [], max_rows: args.max_rows || 200 });
      if (args.action === 'execute') return c.call('sql.execute', { db, sql: args.sql, params: args.params || [], dry_run: Boolean(args.dry_run) });
      if (args.action === 'dump') return c.call('sql.dump', { db, tables: args.tables });
      return c.call('sql.import', { db, sql: args.sql });
    }

    case 'bridge_logs_ops': {
      const c = getClient(args.profile);
      if (args.action === 'logs_discover') return c.call('logs.discover');
      if (args.action === 'logs_tail') return c.call('logs.tail', { path: args.path || 'error_log', lines: args.lines || 100, contains: args.contains || '', regex: args.regex || '' });
      if (args.action === 'http_probe') return c.call('ops.http_probe', { url: args.url });
      if (args.action === 'opcache_reset') return c.call('ops.opcache_reset');
      if (args.action === 'maintenance') return c.call('ops.maintenance', { state: args.state || 'status', message: args.message });
      if (args.action === 'audit_tail') return c.call('ops.audit_tail', { lines: args.lines || 50 });
      return c.call('ops.audit_verify');
    }

    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}

// ------------------------------------------------------------ Stdio Transport (NDJSON + Content-Length)

let useContentLength = false;
let buffer = Buffer.alloc(0);

function send(msg) {
  const json = JSON.stringify(msg);
  if (useContentLength) {
    const len = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
  } else {
    process.stdout.write(json + '\n');
  }
}

async function processRpc(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;

  if (method === 'notifications/initialized' || method === 'initialized') {
    return;
  }
  if (method === 'ping') {
    if (id !== undefined) send({ jsonrpc: '2.0', id, result: {} });
    return;
  }
  if (method === 'initialize') {
    const reqVer = params?.protocolVersion;
    const version = PROTOCOL_VERSIONS.includes(reqVer) ? reqVer : PROTOCOL_VERSIONS[0];
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: version,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    });
    return;
  }
  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }
  if (method === 'tools/call') {
    try {
      const result = await handleToolCall(params?.name, params?.arguments || {});
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          isError: result && result.ok === false,
        },
      });
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify({ ok: false, error: err.code || 'tool_error', message: err.message }) }],
          isError: true,
        },
      });
    }
    return;
  }

  if (id !== undefined) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
}

function drainBuffer() {
  while (buffer.length > 0) {
    const asStr = buffer.toString('utf8');
    if (/^Content-Length:/i.test(asStr)) {
      useContentLength = true;
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) return;
      const header = buffer.subarray(0, headerEnd).toString('utf8');
      const m = header.match(/Content-Length:\s*(\d+)/i);
      const len = m ? Number(m[1]) : 0;
      const total = headerEnd + 4 + len;
      if (buffer.length < total) return;
      const bodyStr = buffer.subarray(headerEnd + 4, total).toString('utf8');
      buffer = buffer.subarray(total);
      try {
        processRpc(JSON.parse(bodyStr)).catch(() => {});
      } catch {
        // ignore malformed frame
      }
      continue;
    }

    const nl = buffer.indexOf('\n');
    if (nl === -1) return;
    const line = buffer.subarray(0, nl).toString('utf8').trim();
    buffer = buffer.subarray(nl + 1);
    if (!line) continue;
    try {
      processRpc(JSON.parse(line)).catch(() => {});
    } catch {
      // ignore malformed line
    }
  }
}

process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  drainBuffer();
});

process.stdin.on('end', () => process.exit(0));
