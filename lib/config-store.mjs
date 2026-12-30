/**
 * AgentBridge Multi-Profile Configuration & Known-Hosts Store
 *
 * Searches upward from cwd for `.agent-bridge/` (project-local), falling back
 * to `~/.agent-bridge/` (user-global). Keeps private keys, knock tokens, and
 * active sessions strictly isolated from git repositories.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const CONFIG_DIR_NAME = '.agent-bridge';
export const DEFAULT_SYNC_EXCLUDES = [
  '.git',
  'node_modules',
  'vendor',
  '.agent-bridge',
  'dist',
  '_vault',
  'storage/sessions',
  'uploads',
];

export function findConfigDir(startDir = process.cwd(), { createProjectLocal = false } = {}) {
  const envDir = process.env.AGENT_BRIDGE_HOME;
  if (envDir && envDir.trim()) {
    const resolved = path.resolve(envDir.trim());
    ensureStoreDirs(resolved);
    return resolved;
  }

  let cur = path.resolve(startDir);
  while (true) {
    const candidate = path.join(cur, CONFIG_DIR_NAME);
    if (fs.existsSync(path.join(candidate, 'config.json')) || fs.existsSync(candidate)) {
      ensureStoreDirs(candidate);
      return candidate;
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  const target = createProjectLocal
    ? path.join(path.resolve(startDir), CONFIG_DIR_NAME)
    : path.join(os.homedir(), CONFIG_DIR_NAME);
  ensureStoreDirs(target);
  return target;
}

export function ensureStoreDirs(configDir) {
  for (const sub of ['', 'keys', 'sessions']) {
    const dir = path.join(configDir, sub);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
  }
}

export function ensureGitignoreEntry(projectDir, entry = '.agent-bridge/') {
  const gitignorePath = path.join(projectDir, '.gitignore');
  if (!fs.existsSync(gitignorePath)) return false;
  const content = fs.readFileSync(gitignorePath, 'utf8');
  const lines = content.split(/\r?\n/).map((l) => l.trim());
  if (lines.includes(entry) || lines.includes(entry.replace(/\/$/, ''))) return false;
  const sep = content.endsWith('\n') || content.length === 0 ? '' : '\n';
  fs.writeFileSync(gitignorePath, `${content}${sep}${entry}\n`, 'utf8');
  return true;
}

export function loadConfig(configDir) {
  const cfgPath = path.join(configDir, 'config.json');
  if (!fs.existsSync(cfgPath)) {
    return {
      version: 2,
      activeProfile: 'default',
      profiles: {},
    };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object') {
      return { version: 2, activeProfile: 'default', profiles: {} };
    }
    return {
      version: 2,
      activeProfile: parsed.activeProfile || 'default',
      profiles: parsed.profiles && typeof parsed.profiles === 'object' ? parsed.profiles : {},
    };
  } catch {
    return { version: 2, activeProfile: 'default', profiles: {} };
  }
}

export function saveConfig(configDir, cfg) {
  ensureStoreDirs(configDir);
  const cfgPath = path.join(configDir, 'config.json');
  const tmp = `${cfgPath}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, cfgPath);
  return cfgPath;
}

export function normalizeRemoteUrl(url) {
  let clean = String(url || '').trim().replace(/\/+$/, '');
  if (!clean) return '';
  if (!/\.php$/i.test(clean)) {
    clean += '/index.php';
  }
  return clean;
}

export function getProfile(configDir, profileName = null) {
  const cfg = loadConfig(configDir);
  const name = profileName || process.env.AGENT_BRIDGE_PROFILE || cfg.activeProfile || 'default';
  const stored = cfg.profiles[name] || {};

  const remoteUrl = normalizeRemoteUrl(process.env.AGENT_BRIDGE_URL || stored.remoteUrl || '');
  const knockToken = process.env.AGENT_BRIDGE_KNOCK || stored.knockToken || '';
  const keyFile = process.env.AGENT_BRIDGE_KEY_FILE
    || (stored.keyFile ? (path.isAbsolute(stored.keyFile) ? stored.keyFile : path.join(configDir, stored.keyFile)) : path.join(configDir, 'keys', `${name}.key`));
  const passphrase = process.env.AGENT_BRIDGE_KEY_PASSPHRASE || '';
  const totpCode = process.env.AGENT_BRIDGE_TOTP_CODE || '';
  const sessionFile = path.join(configDir, 'sessions', `${name}.session.json`);
  const agentName = process.env.AGENT_BRIDGE_CLIENT_NAME || stored.agentName || 'agent-bridge-cli';

  return {
    name,
    configDir,
    exists: Boolean(cfg.profiles[name]),
    remoteUrl,
    knockToken,
    keyFile,
    pubFile: keyFile.replace(/\.key$/i, '') + '.pub',
    sessionFile,
    passphrase,
    totpCode,
    agentName,
    hostKeyFingerprint: stored.hostKeyFingerprint || '',
    projectRootLocal: stored.projectRootLocal || path.dirname(configDir),
    folderName: stored.folderName || 'agent-bridge',
    requireStagingBeforeProd: Boolean(stored.requireStagingBeforeProd),
    excludes: Array.isArray(stored.excludes) ? stored.excludes : DEFAULT_SYNC_EXCLUDES,
  };
}

export function upsertProfile(configDir, name, data, setActive = true) {
  const cfg = loadConfig(configDir);
  const existing = cfg.profiles[name] || {};
  cfg.profiles[name] = {
    ...existing,
    ...data,
    remoteUrl: normalizeRemoteUrl(data.remoteUrl ?? existing.remoteUrl ?? ''),
    updatedAt: new Date().toISOString(),
  };
  if (setActive || !cfg.activeProfile || !cfg.profiles[cfg.activeProfile]) {
    cfg.activeProfile = name;
  }
  saveConfig(configDir, cfg);
  return cfg.profiles[name];
}

export function loadKnownHosts(configDir) {
  const khPath = path.join(configDir, 'known_hosts.json');
  if (!fs.existsSync(khPath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(khPath, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

export function saveKnownHosts(configDir, hosts) {
  ensureStoreDirs(configDir);
  const khPath = path.join(configDir, 'known_hosts.json');
  const tmp = `${khPath}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(hosts, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, khPath);
}

export function pinHostKey(configDir, remoteUrl, fingerprint, hostKeyOpenssh) {
  const hosts = loadKnownHosts(configDir);
  hosts[normalizeRemoteUrl(remoteUrl)] = {
    fingerprint,
    hostKeyOpenssh,
    pinnedAt: new Date().toISOString(),
  };
  saveKnownHosts(configDir, hosts);
}

export function checkHostKey(configDir, remoteUrl, fingerprint, hostKeyOpenssh, { trustNew = false } = {}) {
  const key = normalizeRemoteUrl(remoteUrl);
  const hosts = loadKnownHosts(configDir);
  const existing = hosts[key];

  if (!existing) {
    pinHostKey(configDir, key, fingerprint, hostKeyOpenssh);
    return { status: 'pinned_tofu', fingerprint };
  }
  if (existing.fingerprint === fingerprint) {
    return { status: 'verified', fingerprint };
  }
  if (trustNew) {
    pinHostKey(configDir, key, fingerprint, hostKeyOpenssh);
    return { status: 'updated', previous: existing.fingerprint, fingerprint };
  }
  const err = new Error(
    `HOST_KEY_MISMATCH for ${key}: expected ${existing.fingerprint}, got ${fingerprint}. Possible MITM attack or re-installed server! Pass --trust-new-host-key only if you regenerated the server host key.`
  );
  err.code = 'HOST_KEY_MISMATCH';
  throw err;
}
