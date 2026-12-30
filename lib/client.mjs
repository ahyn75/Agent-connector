/**
 * AgentBridge SSH+ v2 Transport Client
 *
 * - Mutual-auth handshake (verifies Server Host Key signature + known_hosts pinning + server_proof)
 * - Ephemeral ECDH (prime256v1) + HKDF-SHA256 + AES-256-GCM (PFS)
 * - Automatic raw DEFLATE compression (> 512 bytes)
 * - Detached per-packet asymmetric signature + strict monotonic sequence counter
 * - Mid-session rekeying, auto-reconnect on expired/desynced sessions
 * - Chunked upload/download + Turbo ZIP deploy + directory diff & sync
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  decryptPrivateKeyContainer,
  deriveRekeyKeys,
  deriveSessionKeys,
  deriveSharedSecret,
  generateEcdhKeypair,
  kexTranscript,
  maybeCompress,
  maybeDecompress,
  packetSignatureTranscript,
  parseAuthorizedKeyLine,
  sha256Hex,
  signMessage,
  timingSafeEqualStr,
  verifySignature,
} from './crypto-sshplus.mjs';
import { checkHostKey } from './config-store.mjs';
import { zipDirectory } from './zip.mjs';

export const DEFAULT_CHUNK_SIZE = 256 * 1024; // 256 KB raw (~340 KB base64)

export class BridgeClient {
  constructor(profile, options = {}) {
    this.profile = profile;
    this.trustNewHostKey = Boolean(options.trustNewHostKey);
    this.totpOverride = options.totp || profile.totpCode || '';
    this.passphrase = options.passphrase || profile.passphrase || '';
    this.timeoutMs = Number(options.timeoutMs) || 35000;
    this._cachedKey = null;
    this._chain = Promise.resolve();
  }

  loadClientKey() {
    if (this._cachedKey) return this._cachedKey;
    if (!fs.existsSync(this.profile.keyFile)) {
      throw new Error(`Client private key not found: ${this.profile.keyFile}. Run \`agent-bridge pack\` or \`agent-bridge keygen\`.`);
    }
    const raw = fs.readFileSync(this.profile.keyFile, 'utf8');
    this._cachedKey = decryptPrivateKeyContainer(raw, this.passphrase);
    return this._cachedKey;
  }

  async _rawPost(payload) {
    if (!this.profile.remoteUrl) {
      throw new Error('No remoteUrl configured for active profile. Run `agent-bridge pack --url <url>` first.');
    }
    const bodyObj = this.profile.knockToken ? { ...payload, _knock: this.profile.knockToken } : payload;
    const headers = {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Agent-Name': this.profile.agentName || 'agent-bridge-cli',
    };
    if (this.profile.knockToken) {
      headers['X-Agent-Knock'] = this.profile.knockToken;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    let res;
    try {
      res = await fetch(this.profile.remoteUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(bodyObj),
        signal: ctrl.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    const text = await res.text();
    let decoded;
    try {
      decoded = JSON.parse(text);
    } catch {
      const err = new Error(`Non-JSON response (HTTP ${res.status}): ${text.slice(0, 300)}`);
      err.httpStatus = res.status;
      throw err;
    }
    return { httpStatus: res.status, body: decoded };
  }

  _loadSession() {
    if (!fs.existsSync(this.profile.sessionFile)) return null;
    try {
      const s = JSON.parse(fs.readFileSync(this.profile.sessionFile, 'utf8'));
      const key = this.loadClientKey();
      if (
        s &&
        s.protocol === 'ssh_plus_v2' &&
        s.remoteUrl === this.profile.remoteUrl &&
        s.keyFingerprint === key.fingerprint &&
        Number(s.expiresAt) > Math.floor(Date.now() / 1000) + 15
      ) {
        return s;
      }
    } catch {
      return null;
    }
    return null;
  }

  _saveSession(sess) {
    fs.mkdirSync(path.dirname(this.profile.sessionFile), { recursive: true, mode: 0o700 });
    const tmp = `${this.profile.sessionFile}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(sess, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, this.profile.sessionFile);
  }

  _clearSession() {
    if (fs.existsSync(this.profile.sessionFile)) {
      try {
        fs.unlinkSync(this.profile.sessionFile);
      } catch {
        // ignore
      }
    }
  }

  async handshake() {
    const key = this.loadClientKey();
    const ecdh = generateEcdhKeypair();
    const clientNonce = crypto.randomBytes(32).toString('base64');

    // Step 1: Request single-use challenge + Server Host Key proof
    const chResp = await this._rawPost({
      action: 'auth.challenge',
      params: {
        key_id: key.fingerprint,
        client_nonce: clientNonce,
        client_eph_pub: ecdh.pubPem,
      },
    });
    if (!chResp.body?.ok) {
      throw new Error(`SSH+ v2 challenge failed: ${chResp.body?.error || chResp.httpStatus} — ${chResp.body?.message || ''}`);
    }

    const ch = chResp.body.data;
    const hostPub = parseAuthorizedKeyLine(ch.host_key_openssh);
    if (hostPub.fingerprint !== ch.host_key_fingerprint) {
      throw new Error('Server host key fingerprint mismatch inside challenge response!');
    }

    // Verify Server Host Key signature BEFORE pinning or sending client signature
    const transcript = kexTranscript({
      challengeId: ch.challenge_id,
      keyFingerprint: key.fingerprint,
      hostKeyFingerprint: hostPub.fingerprint,
      clientNonce,
      serverNonce: ch.server_nonce,
      clientEphPubPem: ecdh.pubPem,
      serverEphPubPem: ch.server_eph_pub,
    });
    if (!verifySignature(hostPub, transcript, ch.server_host_sig)) {
      throw new Error('CRITICAL: Server Host Key signature verification FAILED (possible MITM attack)!');
    }

    // Pin or verify against known_hosts.json
    const hostCheck = checkHostKey(
      this.profile.configDir,
      this.profile.remoteUrl,
      hostPub.fingerprint,
      ch.host_key_openssh,
      { trustNew: this.trustNewHostKey }
    );

    // Step 2: Sign transcript with client private key and open PFS session
    const shared = deriveSharedSecret(ch.server_eph_pub, ecdh.priv);
    const clientSig = signMessage(key.algo, key.privateKey, transcript);
    const openResp = await this._rawPost({
      action: 'auth.open',
      params: {
        challenge_id: ch.challenge_id,
        key_id: key.fingerprint,
        signature: clientSig,
      },
    });
    if (!openResp.body?.ok) {
      throw new Error(`SSH+ v2 session open failed: ${openResp.body?.error || openResp.httpStatus} — ${openResp.body?.message || ''}`);
    }

    const data = openResp.body.data;
    const keys = deriveSessionKeys(shared, transcript);
    const expectedProof = crypto.createHmac('sha256', keys.proofKey).update(data.session_id, 'utf8').digest('base64');
    if (!timingSafeEqualStr(expectedProof, data.server_proof || '')) {
      throw new Error('CRITICAL: Server proof verification FAILED (possible MITM attack)!');
    }

    const session = {
      protocol: 'ssh_plus_v2',
      remoteUrl: this.profile.remoteUrl,
      sessionId: data.session_id,
      keyFingerprint: key.fingerprint,
      hostKeyFingerprint: hostPub.fingerprint,
      hostKeyStatus: hostCheck.status,
      c2sKey: keys.c2sKey.toString('base64'),
      s2cKey: keys.s2cKey.toString('base64'),
      lastSeq: 0,
      expiresAt: Number(data.expires_at),
      scopes: data.scopes || [],
      jail: data.jail || '',
    };
    this._saveSession(session);
    return session;
  }

  /**
   * Serialized encrypted call (guarantees strict monotonic seq even under concurrent callers).
   */
  call(action, params = {}, options = {}) {
    const run = this._chain.then(() => this._callUnlocked(action, params, options, false));
    this._chain = run.catch(() => {});
    return run;
  }

  async _callUnlocked(action, params, options, isRetry) {
    const key = this.loadClientKey();
    let sess = this._loadSession();
    if (!sess) {
      sess = await this.handshake();
    }

    const seq = Number(sess.lastSeq || 0) + 1;
    const sessionId = sess.sessionId;
    const c2sKey = Buffer.from(sess.c2sKey, 'base64');
    const s2cKey = Buffer.from(sess.s2cKey, 'base64');

    const innerObj = { action, params };
    const totp = options.totp || this.totpOverride;
    if (totp) innerObj.totp = totp;
    const innerJson = JSON.stringify(innerObj);
    const packed = maybeCompress(innerJson);
    const reqAad = `AGENTBRIDGE-REQ-V2\n${sessionId}\n${seq}\n${packed.comp}`;
    const enc = aesGcmEncrypt(c2sKey, packed.payload, reqAad);
    const pktTranscript = packetSignatureTranscript(sessionId, seq, packed.comp, enc.iv, enc.tag, enc.ciphertextRaw);
    const sig = signMessage(key.algo, key.privateKey, pktTranscript);

    const envelope = {
      ssh_plus: 'v2',
      session_id: sessionId,
      seq,
      comp: packed.comp,
      iv: enc.iv,
      tag: enc.tag,
      ciphertext: enc.ciphertext,
      signature: sig,
    };

    const { body } = await this._rawPost(envelope);

    if (body && body.ssh_plus === 'v2' && body.iv && body.tag && body.ciphertext !== undefined) {
      const status = Number(body.status || 200);
      const resComp = body.comp || 'none';
      const resAad = `AGENTBRIDGE-RES-V2\n${sessionId}\n${seq}\n${status}\n${resComp}`;
      const decrypted = aesGcmDecrypt(s2cKey, body.iv, body.tag, body.ciphertext, resAad);
      const decoded = JSON.parse(maybeDecompress(decrypted, resComp));
      sess.lastSeq = seq;

      // Apply rotated session keys after auth.rekey succeeds
      if (action === 'auth.rekey' && decoded?.ok && decoded?.data?.server_nonce && params?.client_nonce) {
        const nextKeys = deriveRekeyKeys(c2sKey, s2cKey, sessionId, seq, params.client_nonce, decoded.data.server_nonce);
        sess.c2sKey = nextKeys.c2sKey.toString('base64');
        sess.s2cKey = nextKeys.s2cKey.toString('base64');
      }

      if (action === 'auth.close') {
        this._clearSession();
      } else {
        this._saveSession(sess);
      }
      return decoded;
    }

    const errCode = body?.error || '';
    if (!isRetry && ['session_not_found', 'session_expired', 'seq_mismatch'].includes(errCode)) {
      this._clearSession();
      return this._callUnlocked(action, params, options, true);
    }
    return body;
  }

  async rekey() {
    const clientNonce = crypto.randomBytes(32).toString('base64');
    return this.call('auth.rekey', { client_nonce: clientNonce });
  }

  async logout() {
    if (!this._loadSession()) {
      this._clearSession();
      return { ok: true, data: { closed: false } };
    }
    const res = await this.call('auth.close', {});
    this._clearSession();
    return res;
  }

  // ------------------------------------------------------------ High-Level Helpers

  async uploadFile(localPath, remotePath, { chunkSize = DEFAULT_CHUNK_SIZE, backup = true, validatePhp = true } = {}) {
    if (!fs.existsSync(localPath)) {
      throw new Error(`Local file not found: ${localPath}`);
    }
    const data = fs.readFileSync(localPath);
    const sha256 = sha256Hex(data);
    if (data.length <= chunkSize) {
      return this.call('fs.write', {
        path: remotePath,
        content: data.toString('base64'),
        encoding: 'base64',
        backup,
        validate_php: validatePhp,
      });
    }

    const uploadId = `up_${crypto.randomBytes(10).toString('hex')}`;
    const totalChunks = Math.ceil(data.length / chunkSize);
    for (let i = 0; i < totalChunks; i++) {
      const slice = data.subarray(i * chunkSize, (i + 1) * chunkSize);
      const r = await this.call('fs.upload_chunk', {
        upload_id: uploadId,
        chunk_index: i,
        data_b64: slice.toString('base64'),
      });
      if (!r?.ok) return r;
    }
    return this.call('fs.upload_commit', {
      upload_id: uploadId,
      path: remotePath,
      total_chunks: totalChunks,
      expected_sha256: sha256,
      backup,
      validate_php: validatePhp,
    });
  }

  async downloadFile(remotePath, localPath, { chunkSize = DEFAULT_CHUNK_SIZE } = {}) {
    let offset = 0;
    const chunks = [];
    let expectedSha = null;
    while (true) {
      const res = await this.call('fs.download_chunk', {
        path: remotePath,
        offset,
        length: chunkSize,
      });
      if (!res?.ok) return res;
      const d = res.data;
      if (offset === 0 && d.sha256) expectedSha = d.sha256;
      chunks.push(Buffer.from(d.data_b64 || '', 'base64'));
      if (d.eof || d.bytes_read === 0) break;
      offset = Number(d.next_offset);
    }
    const full = Buffer.concat(chunks);
    const actualSha = sha256Hex(full);
    if (expectedSha && actualSha !== expectedSha) {
      throw new Error(`Downloaded SHA-256 mismatch for ${remotePath}: expected ${expectedSha}, got ${actualSha}`);
    }
    fs.mkdirSync(path.dirname(localPath), { recursive: true });
    fs.writeFileSync(localPath, full);
    return { ok: true, data: { path: remotePath, savedTo: localPath, bytes: full.length, sha256: actualSha } };
  }

  /**
   * Build local manifest matching server's `fs.manifest` format.
   */
  buildLocalManifest(localRoot, subdir = '', excludes = this.profile.excludes) {
    const cleanSub = subdir.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    const startDir = cleanSub ? path.join(localRoot, cleanSub) : localRoot;
    const exSet = new Set((excludes || []).map((e) => e.toLowerCase().replace(/^\/+|\/+$/g, '')));
    const files = {};

    function isExcluded(relPath) {
      const lower = relPath.toLowerCase();
      const base = path.posix.basename(lower);
      for (const ex of exSet) {
        if (ex.includes('/')) {
          if (lower === ex || lower.startsWith(ex + '/')) return true;
        } else if (base === ex || lower === ex || lower.startsWith(ex + '/')) {
          return true;
        }
      }
      if (base === '.env' || base.startsWith('.env.') || base === '.hub.env' || /\.(pem|key|pfx|p12)$/i.test(base)) {
        return true;
      }
      return false;
    }

    function walk(absDir, relDir) {
      if (!fs.existsSync(absDir)) return;
      for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
        if (entry.isSymbolicLink()) continue;
        const childRel = relDir ? `${relDir}/${entry.name}` : entry.name;
        if (isExcluded(childRel)) continue;
        const childAbs = path.join(absDir, entry.name);
        if (entry.isDirectory()) {
          walk(childAbs, childRel);
        } else if (entry.isFile()) {
          const data = fs.readFileSync(childAbs);
          files[childRel] = {
            path: childRel,
            size: data.length,
            sha256: sha256Hex(data),
          };
        }
      }
    }

    walk(startDir, cleanSub);
    return files;
  }

  async diff(subdir = '', localRoot = this.profile.projectRootLocal) {
    const remoteRes = await this.call('fs.manifest', { path: subdir, exclude: this.profile.excludes });
    if (!remoteRes?.ok) return remoteRes;
    const remoteFiles = remoteRes.data.files || {};
    const localFiles = this.buildLocalManifest(localRoot, subdir);

    const modified = [];
    const onlyLocal = [];
    const onlyRemote = [];
    for (const [p, info] of Object.entries(localFiles)) {
      if (!remoteFiles[p]) onlyLocal.push(p);
      else if (info.sha256 !== remoteFiles[p].sha256) modified.push(p);
    }
    for (const p of Object.keys(remoteFiles)) {
      if (!localFiles[p]) onlyRemote.push(p);
    }
    return {
      ok: true,
      data: {
        subdir,
        modified_count: modified.length,
        only_local_count: onlyLocal.length,
        only_remote_count: onlyRemote.length,
        modified,
        only_local: onlyLocal,
        only_remote: onlyRemote,
      },
    };
  }

  /**
   * Turbo ZIP Deploy: packs a local directory into one ZIP, uploads via chunks, extracts server-side.
   */
  async turboDeployDir(localDir, remoteDest = '', { exclude = this.profile.excludes, deleteZip = true } = {}) {
    const tmpZip = path.join(os.tmpdir(), `ab_deploy_${crypto.randomBytes(6).toString('hex')}.zip`);
    try {
      const zipped = zipDirectory(localDir, tmpZip, { exclude });
      const remoteZip = `.ab_turbo_${crypto.randomBytes(4).toString('hex')}.zip`;
      const up = await this.uploadFile(tmpZip, remoteZip, { backup: false, validatePhp: false });
      if (!up?.ok) return up;
      const ext = await this.call('archive.unzip', {
        path: remoteZip,
        destination: remoteDest,
        delete_after: deleteZip,
        validate_php: true,
      });
      return {
        ok: Boolean(ext?.ok),
        data: {
          zip_bytes: zipped.bytes,
          zip_entries: zipped.entries,
          extract: ext?.data,
          error: ext?.ok ? undefined : ext,
        },
      };
    } finally {
      if (fs.existsSync(tmpZip)) {
        try {
          fs.unlinkSync(tmpZip);
        } catch {
          // ignore
        }
      }
    }
  }
}
