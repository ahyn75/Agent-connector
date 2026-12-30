/**
 * AgentBridge 1-Command Server Packager & Skill/Plugin Installer
 *
 * `packServerBundle()` produces ONE drop-in folder + ready-to-upload `.zip` file
 * with pre-generated SSH+ v2 Host Key, Client Key, authorized_keys, stealth Knock Token,
 * webhook secret, optional TOTP 2FA secret, and pre-pinned `known_hosts.json`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  encryptPrivateKeyContainer,
  generateKeypair,
  generateTotpSecret,
  makeOtpAuthUri,
  randomHex,
} from './crypto-sshplus.mjs';
import {
  ensureGitignoreEntry,
  ensureStoreDirs,
  normalizeRemoteUrl,
  pinHostKey,
  upsertProfile,
} from './config-store.mjs';
import { zipDirectory } from './zip.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '..');
export const SERVER_TEMPLATE_DIR = path.join(REPO_ROOT, 'server-template', 'agent-bridge');

function copyDirRecursive(src, dst, filterFn = null) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (filterFn && !filterFn(srcPath, entry)) continue;
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, dstPath, filterFn);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

export function inferFolderAndRootOffset(rawUrl, explicitFolder, explicitOffset) {
  let folderName = explicitFolder || '';
  let rootOffset = explicitOffset || '';

  if (rawUrl) {
    try {
      const u = new URL(rawUrl);
      const segments = u.pathname
        .split('/')
        .filter((s) => s && !/\.php$/i.test(s));
      if (!folderName) {
        folderName = segments.length > 0 ? segments[segments.length - 1] : 'agent-bridge';
      }
      if (!rootOffset) {
        const depth = Math.max(1, segments.length);
        rootOffset = Array(depth).fill('..').join('/');
      }
    } catch {
      // fall through to defaults
    }
  }
  return {
    folderName: (folderName || 'agent-bridge').replace(/[^A-Za-z0-9._-]/g, '-'),
    rootOffset: rootOffset || '..',
  };
}

export function packServerBundle(options = {}) {
  const {
    url,
    profile = 'default',
    outDir = path.join(process.cwd(), 'dist'),
    configDir,
    projectDir = process.cwd(),
    folderName: explicitFolder,
    rootOffset: explicitOffset,
    stealth = false,
    algo = 'p256',
    passphrase = '',
    scopes = 'read,logs,sql_read,write,delete,sql_write,sql_ddl,exec,ops,webhooks',
    enableTotp = false,
    keyJail = '',
    keyFrom = '',
    keyExpires = '',
    requireStagingBeforeProd = false,
    createZip = true,
  } = options;

  if (!url || !/^https?:\/\//i.test(url)) {
    throw new Error('A valid --url (e.g. https://example.com/agent-bridge) is required.');
  }
  if (!fs.existsSync(SERVER_TEMPLATE_DIR)) {
    throw new Error(`Server template not found at: ${SERVER_TEMPLATE_DIR}`);
  }

  let effectiveFolder = explicitFolder;
  let effectiveUrl = String(url).trim().replace(/\/+$/, '');
  if (stealth && !effectiveFolder) {
    effectiveFolder = `.bridge-${randomHex(4)}`;
    if (!/\.php$/i.test(effectiveUrl)) {
      effectiveUrl = `${effectiveUrl}/${effectiveFolder}`;
    }
  }
  const { folderName, rootOffset } = inferFolderAndRootOffset(effectiveUrl, effectiveFolder, explicitOffset);
  const normalizedUrl = normalizeRemoteUrl(effectiveUrl);

  ensureStoreDirs(configDir);
  const keyFile = path.join(configDir, 'keys', `${profile}.key`);
  const pubFile = path.join(configDir, 'keys', `${profile}.pub`);

  // 1. Generate or reuse client SSH+ v2 keypair
  let clientPubLine;
  let clientFingerprint;
  let clientKeyCreated = false;
  if (fs.existsSync(keyFile)) {
    const existing = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    clientPubLine = existing.public_openssh;
    clientFingerprint = existing.fingerprint;
  } else {
    const kp = generateKeypair(algo, `agentbridge-${profile}`);
    fs.writeFileSync(keyFile, encryptPrivateKeyContainer(kp, passphrase), { mode: 0o600 });
    fs.writeFileSync(pubFile, kp.publicOpenssh + '\n', 'utf8');
    clientPubLine = kp.publicOpenssh;
    clientFingerprint = kp.fingerprint;
    clientKeyCreated = true;
  }

  // 2. Build authorized_keys line with optional per-key policies
  const policyOpts = [];
  if (keyJail) policyOpts.push(`jail="${keyJail}"`);
  if (keyFrom) policyOpts.push(`from="${keyFrom}"`);
  if (keyExpires) policyOpts.push(`expires="${keyExpires}"`);
  if (enableTotp) policyOpts.push('totp="required"');
  const authKeyLine = policyOpts.length > 0 ? `${policyOpts.join(',')} ${clientPubLine}` : clientPubLine;

  // 3. Generate unique Server Host Keypair + Knock + Webhook + optional TOTP
  const hostKp = generateKeypair('p256', `agentbridge-host-${profile}`);
  const knockToken = randomHex(32);
  const webhookSecret = randomHex(32);
  const totpSecret = enableTotp ? generateTotpSecret(20) : '';
  const totpUri = enableTotp ? makeOtpAuthUri(totpSecret, `AgentBridge-${profile}`, 'admin') : '';

  // 4. Copy server template into <outDir>/<folderName>
  const bundleDir = path.join(path.resolve(outDir), folderName);
  if (fs.existsSync(bundleDir)) {
    fs.rmSync(bundleDir, { recursive: true, force: true });
  }
  copyDirRecursive(SERVER_TEMPLATE_DIR, bundleDir);

  // 5. Rewrite .htaccess RewriteRule protection path if folderName differs
  const nginxSamplePath = path.join(bundleDir, '_vault', 'nginx.conf.sample');
  if (fs.existsSync(nginxSamplePath)) {
    const nginxSample = fs.readFileSync(nginxSamplePath, 'utf8').replaceAll('/agent-bridge/', `/${folderName}/`);
    fs.writeFileSync(nginxSamplePath, nginxSample, 'utf8');
  }

  // 6. Write pre-configured _vault files
  const vaultDir = path.join(bundleDir, '_vault');
  const envContent = [
    '# AgentBridge SSH+ v2 Server Config (auto-generated)',
    'AGENT_HUB_ENABLED=true',
    'AGENT_HUB_AUTH_MODE=ssh_plus',
    `AGENT_HUB_ROOT_PATH=${rootOffset}`,
    'AGENT_HUB_STEALTH_404=true',
    `AGENT_HUB_KNOCK_TOKEN=${knockToken}`,
    'AGENT_HUB_MAX_AUTH_FAILS=5',
    'AGENT_HUB_BAN_SECONDS=1800',
    'AGENT_HUB_SESSION_TTL=900',
    'AGENT_HUB_SESSION_BIND_IP=true',
    'AGENT_HUB_RATE_LIMIT=240',
    `AGENT_HUB_PERMISSIONS=${scopes}`,
    'AGENT_HUB_ALLOW_SELF_UPDATE=false',
    `AGENT_HUB_TOTP_SECRET=${totpSecret}`,
    `AGENT_HUB_TOTP_MODE=${enableTotp ? 'mutations' : 'off'}`,
    `AGENT_HUB_WEBHOOK_SECRET=${webhookSecret}`,
    '',
  ].join('\n');
  fs.writeFileSync(path.join(vaultDir, '.hub.env'), envContent, { mode: 0o600 });

  fs.writeFileSync(
    path.join(vaultDir, 'authorized_keys'),
    `# AgentBridge SSH+ v2 Authorized Client Keys\n${authKeyLine}\n`,
    { mode: 0o600 }
  );

  const hostKeyRecord = {
    algo: hostKp.algo,
    fingerprint: hostKp.fingerprint,
    public_openssh: hostKp.publicOpenssh,
    private_key: hostKp.privateKey,
    created_at: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(vaultDir, 'host_key.json'), JSON.stringify(hostKeyRecord, null, 2) + '\n', { mode: 0o600 });

  // 7. Create ready-to-upload ZIP archive
  let zipResult = null;
  if (createZip) {
    const zipPath = path.join(path.resolve(outDir), `${folderName}.zip`);
    zipResult = zipDirectory(bundleDir, zipPath, { prefix: folderName, exclude: [] });
  }

  // 8. Save local profile + pre-pin server Host Key in known_hosts.json
  upsertProfile(configDir, profile, {
    remoteUrl: normalizedUrl,
    knockToken,
    keyFile: path.relative(configDir, keyFile),
    hostKeyFingerprint: hostKp.fingerprint,
    projectRootLocal: path.resolve(projectDir),
    folderName,
    requireStagingBeforeProd,
  }, true);
  pinHostKey(configDir, normalizedUrl, hostKp.fingerprint, hostKp.publicOpenssh);
  ensureGitignoreEntry(projectDir, '.agent-bridge/');

  return {
    ok: true,
    profile,
    remoteUrl: normalizedUrl,
    bundleDir,
    zipPath: zipResult?.zipPath || null,
    zipBytes: zipResult?.bytes || 0,
    folderName,
    rootOffset,
    clientKeyFile: keyFile,
    clientKeyCreated,
    clientFingerprint,
    hostKeyFingerprint: hostKp.fingerprint,
    scopes: scopes.split(',').map((s) => s.trim()).filter(Boolean),
    stealth404: true,
    totpEnabled: enableTotp,
    totpSecret: enableTotp ? totpSecret : null,
    totpUri: enableTotp ? totpUri : null,
    webhookSecret,
    instructions: [
      `1. Upload ${zipResult ? zipResult.zipPath : bundleDir} to your web host (e.g. public_html/).`,
      zipResult ? `2. Extract the ZIP so the folder sits at public_html/${folderName}/.` : `2. Ensure the folder sits at public_html/${folderName}/.`,
      `3. Test connection: node bin/agent-bridge.mjs health --profile=${profile}`,
      '4. Your client private key NEVER leaves your machine, and the server host key is already pinned in known_hosts.json!',
    ],
  };
}

/**
 * Install AgentBridge as a standalone portable Skill or Antigravity Plugin.
 */
export function installSkillOrPlugin({ targetWorkspace = null, globalAntigravity = false } = {}) {
  if (!targetWorkspace && !globalAntigravity) {
    throw new Error('Specify --target <workspace_dir> or --global-antigravity.');
  }

  const results = [];
  const runtimeDirs = ['bin', 'lib', 'server-template', 'assets'];

  if (targetWorkspace) {
    const dest = path.join(path.resolve(targetWorkspace), '.agents', 'skills', 'agent-bridge');
    fs.mkdirSync(dest, { recursive: true });
    copyDirRecursive(path.join(REPO_ROOT, 'skills', 'agent-bridge'), dest);
    for (const d of runtimeDirs) {
      copyDirRecursive(path.join(REPO_ROOT, d), path.join(dest, 'runtime', d));
    }
    fs.copyFileSync(path.join(REPO_ROOT, 'package.json'), path.join(dest, 'runtime', 'package.json'));
    results.push({ type: 'workspace_skill', path: dest });
  }

  if (globalAntigravity) {
    const pluginDir = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'agent-bridge');
    fs.mkdirSync(pluginDir, { recursive: true });
    for (const file of ['plugin.json', 'README.md', 'package.json']) {
      const src = path.join(REPO_ROOT, file);
      if (fs.existsSync(src)) fs.copyFileSync(src, path.join(pluginDir, file));
    }
    for (const d of ['bin', 'lib', 'server-template', 'assets', 'rules', 'skills']) {
      const src = path.join(REPO_ROOT, d);
      if (fs.existsSync(src)) copyDirRecursive(src, path.join(pluginDir, d));
    }
    const mcpAbs = path.join(pluginDir, 'bin', 'mcp-server.mjs');
    fs.writeFileSync(
      path.join(pluginDir, 'mcp_config.json'),
      JSON.stringify({
        mcpServers: {
          'agent-bridge-mcp': {
            command: 'node',
            args: [mcpAbs],
          },
        },
      }, null, 2) + '\n',
      'utf8'
    );
    results.push({ type: 'global_antigravity_plugin', path: pluginDir, mcpEntry: mcpAbs });
  }

  return { ok: true, installed: results };
}
