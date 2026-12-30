/**
 * AgentBridge SSH+ v2 Cryptographic & Protocol Layer (Zero external dependencies)
 *
 * Implements OpenSSH-compatible wire keys (p256, p384, ed25519, rsa-4096),
 * PBKDF2-SHA256 + AES-256-GCM encrypted key containers, ephemeral ECDH (prime256v1)
 * mutual-auth KEX transcript, HKDF-SHA256 key derivation, AES-256-GCM packet
 * encryption with optional raw DEFLATE compression, and RFC 6238 TOTP.
 *
 * 100% wire-compatible with server-template/agent-bridge/core/AgentBridgeEngine.php.
 */

import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const KEY_CONTAINER_FORMAT = 'agentbridge-sshplus-key-v2';
export const MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024;
export const COMPRESS_THRESHOLD_BYTES = 512;

const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
const P384_SPKI_PREFIX = Buffer.from('3076301006072a8648ce3d020106052b81040022036200', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const RSA_ALG_ID = Buffer.from('300d06092a864886f70d0101010500', 'hex');

const KNOWN_KEY_TYPES = [
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ssh-rsa',
  'ssh-ed25519',
];

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// ------------------------------------------------------------ SSH Wire Helpers

export function sshPackString(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

export function sshUnpackString(blob, state) {
  if (state.offset + 4 > blob.length) {
    throw new Error('Truncated SSH wire string length.');
  }
  const len = blob.readUInt32BE(state.offset);
  state.offset += 4;
  if (len < 0 || state.offset + len > blob.length) {
    throw new Error('Truncated SSH wire string payload.');
  }
  const out = blob.subarray(state.offset, state.offset + len);
  state.offset += len;
  return out;
}

export function fingerprintFromWire(wireBlob) {
  const hash = crypto.createHash('sha256').update(wireBlob).digest('base64').replace(/=+$/, '');
  return `SHA256:${hash}`;
}

export function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let tmp = len;
  while (tmp > 0) {
    bytes.unshift(tmp & 0xff);
    tmp >>= 8;
  }
  return Buffer.concat([Buffer.from([0x80 | bytes.length]), Buffer.from(bytes)]);
}

function derSeq(content) {
  return Buffer.concat([Buffer.from([0x30]), derLen(content.length), content]);
}

function derBitString(content) {
  const payload = Buffer.concat([Buffer.from([0x00]), content]);
  return Buffer.concat([Buffer.from([0x03]), derLen(payload.length), payload]);
}

function stripLeadingZeros(buf) {
  let i = 0;
  while (i < buf.length && buf[i] === 0) i++;
  return buf.subarray(i);
}

function derInt(rawBytes) {
  let stripped = stripLeadingZeros(rawBytes);
  if (stripped.length === 0) stripped = Buffer.from([0]);
  if (stripped[0] & 0x80) stripped = Buffer.concat([Buffer.from([0]), stripped]);
  return Buffer.concat([Buffer.from([0x02]), derLen(stripped.length), stripped]);
}

function sshMpint(rawBytes) {
  const stripped = stripLeadingZeros(rawBytes);
  if (stripped.length === 0) return Buffer.alloc(0);
  if (stripped[0] & 0x80) return Buffer.concat([Buffer.from([0]), stripped]);
  return stripped;
}

function base64UrlToBuf(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

function padLeft(buf, targetLen) {
  if (buf.length === targetLen) return buf;
  if (buf.length > targetLen) return buf.subarray(buf.length - targetLen);
  return Buffer.concat([Buffer.alloc(targetLen - buf.length), buf]);
}

function derToPem(der, label) {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

// ------------------------------------------------------------ Key Generation & Parsing

export function normalizeAlgo(algo = 'p256') {
  switch (String(algo).trim().toLowerCase()) {
    case 'p256':
    case 'nistp256':
    case 'ecdsa-p256':
    case 'ecdsa-sha2-nistp256':
      return 'ecdsa-sha2-nistp256';
    case 'p384':
    case 'nistp384':
    case 'ecdsa-p384':
    case 'ecdsa-sha2-nistp384':
      return 'ecdsa-sha2-nistp384';
    case 'rsa':
    case 'ssh-rsa':
    case 'rsa-sha2-512':
      return 'ssh-rsa';
    case 'ed25519':
    case 'ssh-ed25519':
      return 'ssh-ed25519';
    default:
      throw new Error(`Unsupported key algorithm: ${algo}`);
  }
}

export function generateKeypair(algo = 'p256', comment = 'agent-bridge') {
  const normAlgo = normalizeAlgo(algo);
  const cleanComment = String(comment || 'agent-bridge').replace(/[\r\n]+/g, ' ').trim() || 'agent-bridge';

  if (normAlgo === 'ssh-ed25519') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    const rawPub = base64UrlToBuf(jwk.x);
    if (rawPub.length !== 32) {
      throw new Error('Unexpected Ed25519 public key length.');
    }
    const wire = Buffer.concat([sshPackString('ssh-ed25519'), sshPackString(rawPub)]);
    const fingerprint = fingerprintFromWire(wire);
    return {
      algo: normAlgo,
      privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
      publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
      publicOpenssh: `ssh-ed25519 ${wire.toString('base64')} ${cleanComment}`,
      fingerprint,
    };
  }

  if (normAlgo === 'ecdsa-sha2-nistp256' || normAlgo === 'ecdsa-sha2-nistp384') {
    const is384 = normAlgo === 'ecdsa-sha2-nistp384';
    const namedCurve = is384 ? 'secp384r1' : 'prime256v1';
    const curveName = is384 ? 'nistp384' : 'nistp256';
    const coordLen = is384 ? 48 : 32;

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve });
    const jwk = publicKey.export({ format: 'jwk' });
    const x = padLeft(base64UrlToBuf(jwk.x), coordLen);
    const y = padLeft(base64UrlToBuf(jwk.y), coordLen);
    const point = Buffer.concat([Buffer.from([0x04]), x, y]);
    const wire = Buffer.concat([
      sshPackString(normAlgo),
      sshPackString(curveName),
      sshPackString(point),
    ]);
    const fingerprint = fingerprintFromWire(wire);
    return {
      algo: normAlgo,
      privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
      publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
      publicOpenssh: `${normAlgo} ${wire.toString('base64')} ${cleanComment}`,
      fingerprint,
    };
  }

  // ssh-rsa (4096-bit)
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });
  const jwk = publicKey.export({ format: 'jwk' });
  const eMpint = sshMpint(base64UrlToBuf(jwk.e));
  const nMpint = sshMpint(base64UrlToBuf(jwk.n));
  const wire = Buffer.concat([
    sshPackString('ssh-rsa'),
    sshPackString(eMpint),
    sshPackString(nMpint),
  ]);
  const fingerprint = fingerprintFromWire(wire);
  return {
    algo: 'ssh-rsa',
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
    publicOpenssh: `ssh-rsa ${wire.toString('base64')} ${cleanComment}`,
    fingerprint,
  };
}

export function parseAuthorizedKeyLine(line) {
  const trimmed = String(line || '').trim();
  if (!trimmed || trimmed.startsWith('#')) {
    throw new Error('Empty or comment key line.');
  }

  const options = {};
  let rest = trimmed;
  const firstToken = rest.split(/\s+/, 1)[0] || '';
  if (!KNOWN_KEY_TYPES.includes(firstToken)) {
    let i = 0;
    while (i < rest.length) {
      let key = '';
      while (i < rest.length && rest[i] !== '=' && rest[i] !== ',' && !/\s/.test(rest[i])) {
        key += rest[i++];
      }
      if (!key) break;
      let val = 'true';
      if (i < rest.length && rest[i] === '=') {
        i++;
        if (i < rest.length && rest[i] === '"') {
          i++;
          val = '';
          while (i < rest.length && rest[i] !== '"') {
            if (rest[i] === '\\' && i + 1 < rest.length) i++;
            val += rest[i++];
          }
          if (i < rest.length && rest[i] === '"') i++;
        } else {
          val = '';
          while (i < rest.length && rest[i] !== ',' && !/\s/.test(rest[i])) {
            val += rest[i++];
          }
        }
      }
      options[key.toLowerCase()] = val;
      if (i < rest.length && rest[i] === ',') {
        i++;
        continue;
      }
      while (i < rest.length && /\s/.test(rest[i])) i++;
      break;
    }
    rest = rest.slice(i);
  }

  const parts = rest.trim().split(/\s+/);
  if (parts.length < 2) {
    throw new Error('Malformed OpenSSH public key line.');
  }
  const type = parts[0];
  const b64 = parts[1];
  const comment = parts.slice(2).join(' ').trim();

  if (!KNOWN_KEY_TYPES.includes(type)) {
    throw new Error(`Unsupported OpenSSH key type: ${type}`);
  }

  const wire = Buffer.from(b64, 'base64');
  const state = { offset: 0 };
  const wireType = sshUnpackString(wire, state).toString('utf8');
  if (wireType !== type) {
    throw new Error('SSH key type mismatch between prefix and wire blob.');
  }

  let publicPem;
  if (type === 'ecdsa-sha2-nistp256') {
    const curve = sshUnpackString(wire, state).toString('utf8');
    const point = sshUnpackString(wire, state);
    if (curve !== 'nistp256' || point.length !== 65 || point[0] !== 0x04) {
      throw new Error('Invalid nistp256 EC public point.');
    }
    publicPem = derToPem(Buffer.concat([P256_SPKI_PREFIX, point]), 'PUBLIC KEY');
  } else if (type === 'ecdsa-sha2-nistp384') {
    const curve = sshUnpackString(wire, state).toString('utf8');
    const point = sshUnpackString(wire, state);
    if (curve !== 'nistp384' || point.length !== 97 || point[0] !== 0x04) {
      throw new Error('Invalid nistp384 EC public point.');
    }
    publicPem = derToPem(Buffer.concat([P384_SPKI_PREFIX, point]), 'PUBLIC KEY');
  } else if (type === 'ssh-rsa') {
    const eMpint = sshUnpackString(wire, state);
    const nMpint = sshUnpackString(wire, state);
    const nClean = stripLeadingZeros(nMpint);
    if (nClean.length < 256) {
      throw new Error('RSA public key must be at least 2048 bits.');
    }
    const rsaSeq = derSeq(Buffer.concat([derInt(nMpint), derInt(eMpint)]));
    const spki = derSeq(Buffer.concat([RSA_ALG_ID, derBitString(rsaSeq)]));
    publicPem = derToPem(spki, 'PUBLIC KEY');
  } else if (type === 'ssh-ed25519') {
    const pub = sshUnpackString(wire, state);
    if (pub.length !== 32) {
      throw new Error('Invalid Ed25519 public key length.');
    }
    publicPem = derToPem(Buffer.concat([ED25519_SPKI_PREFIX, pub]), 'PUBLIC KEY');
  }

  if (state.offset !== wire.length) {
    throw new Error('Unexpected trailing bytes in SSH key blob.');
  }

  // Validate PEM parseability
  crypto.createPublicKey(publicPem);

  return {
    algo: type,
    fingerprint: fingerprintFromWire(wire),
    comment,
    publicPem,
    options,
    rawOpenssh: `${type} ${b64}${comment ? ' ' + comment : ''}`,
  };
}

// ------------------------------------------------------------ Sign / Verify

export function signMessage(algo, privateKeyPem, message) {
  const normAlgo = normalizeAlgo(algo);
  const data = Buffer.isBuffer(message) ? message : Buffer.from(message, 'utf8');

  if (normAlgo === 'ssh-ed25519') {
    // Support both PKCS#8 PEM and raw base64 64-byte sodium secret key
    let keyObj;
    if (String(privateKeyPem).includes('BEGIN ')) {
      keyObj = crypto.createPrivateKey(privateKeyPem);
    } else {
      const sk = Buffer.from(privateKeyPem, 'base64');
      const seed = sk.subarray(0, 32);
      const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
      keyObj = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    }
    return crypto.sign(null, data, keyObj).toString('base64');
  }

  if (normAlgo === 'ecdsa-sha2-nistp256') {
    return crypto.sign('sha256', data, { key: privateKeyPem, dsaEncoding: 'der' }).toString('base64');
  }
  if (normAlgo === 'ecdsa-sha2-nistp384') {
    return crypto.sign('sha384', data, { key: privateKeyPem, dsaEncoding: 'der' }).toString('base64');
  }
  if (normAlgo === 'ssh-rsa') {
    return crypto.sign('sha512', data, privateKeyPem).toString('base64');
  }
  throw new Error(`Unsupported signature algorithm: ${algo}`);
}

export function verifySignature(parsedPubKey, message, sigB64) {
  const data = Buffer.isBuffer(message) ? message : Buffer.from(message, 'utf8');
  const sig = Buffer.from(String(sigB64 || ''), 'base64');
  if (!sig.length) return false;

  const algo = parsedPubKey.algo;
  const pubPem = parsedPubKey.publicPem;
  if (!pubPem) return false;

  try {
    if (algo === 'ssh-ed25519') {
      return crypto.verify(null, data, pubPem, sig);
    }
    if (algo === 'ecdsa-sha2-nistp256') {
      return crypto.verify('sha256', data, { key: pubPem, dsaEncoding: 'der' }, sig);
    }
    if (algo === 'ecdsa-sha2-nistp384') {
      return crypto.verify('sha384', data, { key: pubPem, dsaEncoding: 'der' }, sig);
    }
    if (algo === 'ssh-rsa') {
      return crypto.verify('sha512', data, pubPem, sig);
    }
  } catch {
    return false;
  }
  return false;
}

// ------------------------------------------------------------ Key Container (at-rest protection)

export function encryptPrivateKeyContainer(keypair, passphrase = '') {
  const container = {
    format: KEY_CONTAINER_FORMAT,
    algo: keypair.algo,
    fingerprint: keypair.fingerprint,
    public_openssh: keypair.publicOpenssh,
    created_at: new Date().toISOString(),
  };

  if (passphrase) {
    const iterations = 210000;
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(keypair.fingerprint, 'utf8'));
    const ct = Buffer.concat([cipher.update(keypair.privateKey, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    container.encrypted = true;
    container.kdf = 'pbkdf2-sha256';
    container.iterations = iterations;
    container.salt = salt.toString('base64');
    container.iv = iv.toString('base64');
    container.tag = tag.toString('base64');
    container.ciphertext = ct.toString('base64');
  } else {
    container.encrypted = false;
    container.private_key = keypair.privateKey;
  }

  return JSON.stringify(container, null, 2) + '\n';
}

export function decryptPrivateKeyContainer(jsonStr, passphrase = '') {
  let data;
  try {
    data = JSON.parse(jsonStr);
  } catch {
    throw new Error('Private key container is not valid JSON.');
  }
  if (!data || data.format !== KEY_CONTAINER_FORMAT) {
    throw new Error(`Unrecognized private key container format (expected ${KEY_CONTAINER_FORMAT}).`);
  }

  if (data.encrypted) {
    if (!passphrase) {
      throw new Error('Private key is encrypted. Supply --passphrase or AGENT_BRIDGE_KEY_PASSPHRASE.');
    }
    const iterations = Math.max(10000, Number(data.iterations) || 210000);
    const salt = Buffer.from(data.salt || '', 'base64');
    const iv = Buffer.from(data.iv || '', 'base64');
    const tag = Buffer.from(data.tag || '', 'base64');
    const ct = Buffer.from(data.ciphertext || '', 'base64');
    const key = crypto.pbkdf2Sync(passphrase, salt, iterations, 32, 'sha256');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(data.fingerprint || '', 'utf8'));
    decipher.setAuthTag(tag);
    try {
      const pt = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
      return {
        algo: data.algo,
        fingerprint: data.fingerprint,
        publicOpenssh: data.public_openssh,
        privateKey: pt,
        encrypted: true,
      };
    } catch {
      throw new Error('Failed to decrypt private key (wrong passphrase or corrupted file).');
    }
  }

  return {
    algo: data.algo,
    fingerprint: data.fingerprint,
    publicOpenssh: data.public_openssh,
    privateKey: String(data.private_key || ''),
    encrypted: false,
  };
}

// ------------------------------------------------------------ ECDH + HKDF + AEAD + Compression

export function generateEcdhKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  return {
    priv: privateKey,
    pubPem: publicKey.export({ type: 'spki', format: 'pem' }).trim(),
  };
}

export function deriveSharedSecret(peerPubPem, myPrivKey) {
  const peerPub = crypto.createPublicKey(peerPubPem);
  const shared = crypto.diffieHellman({ privateKey: myPrivKey, publicKey: peerPub });
  if (!shared || shared.length < 16) {
    throw new Error('ECDH shared secret derivation failed.');
  }
  return shared;
}

export function deriveSessionKeys(sharedSecret, transcript) {
  const salt = crypto.createHash('sha256').update(Buffer.from(transcript, 'utf8')).digest();
  return {
    c2sKey: Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, 'agentbridge-sshplus-v2-c2s', 32)),
    s2cKey: Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, 'agentbridge-sshplus-v2-s2c', 32)),
    proofKey: Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, 'agentbridge-sshplus-v2-proof', 32)),
  };
}

export function deriveRekeyKeys(c2sKey, s2cKey, sessionId, seq, clientNonceB64, serverNonceB64) {
  const ikm = Buffer.concat([c2sKey, s2cKey]);
  const salt = crypto
    .createHash('sha256')
    .update(`AGENTBRIDGE-REKEY-V2\n${sessionId}\n${seq}\n${clientNonceB64}\n${serverNonceB64}`, 'utf8')
    .digest();
  return {
    c2sKey: Buffer.from(crypto.hkdfSync('sha256', ikm, salt, 'agentbridge-sshplus-v2-rekey-c2s', 32)),
    s2cKey: Buffer.from(crypto.hkdfSync('sha256', ikm, salt, 'agentbridge-sshplus-v2-rekey-s2c', 32)),
  };
}

export function kexTranscript({
  challengeId,
  keyFingerprint,
  hostKeyFingerprint,
  clientNonce,
  serverNonce,
  clientEphPubPem,
  serverEphPubPem,
}) {
  return [
    'AGENTBRIDGE-SSHPLUS-KEX-V2',
    challengeId,
    keyFingerprint,
    hostKeyFingerprint,
    clientNonce,
    serverNonce,
    sha256Hex(String(clientEphPubPem).trim()),
    sha256Hex(String(serverEphPubPem).trim()),
  ].join('\n');
}

export function packetSignatureTranscript(sessionId, seq, comp, ivB64, tagB64, ciphertextRaw) {
  return [
    'AGENTBRIDGE-PKT-V2',
    sessionId,
    String(seq),
    comp,
    ivB64,
    tagB64,
    sha256Hex(ciphertextRaw),
  ].join('\n');
}

export function aesGcmEncrypt(key32, plaintextBuf, aadStr) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv);
  cipher.setAAD(Buffer.from(aadStr, 'utf8'));
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ct.toString('base64'),
    ciphertextRaw: ct,
  };
}

export function aesGcmDecrypt(key32, ivB64, tagB64, ctB64, aadStr) {
  const iv = Buffer.from(ivB64, 'base64');
  const tag = Buffer.from(tagB64, 'base64');
  const ct = Buffer.from(ctB64, 'base64');
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error('Malformed AES-256-GCM envelope fields.');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key32, iv);
  decipher.setAAD(Buffer.from(aadStr, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

export function maybeCompress(plaintextUtf8) {
  const raw = Buffer.from(plaintextUtf8, 'utf8');
  if (raw.length > COMPRESS_THRESHOLD_BYTES) {
    const compressed = zlib.deflateRawSync(raw, { level: 6 });
    if (compressed.length < raw.length) {
      return { comp: 'deflate', payload: compressed };
    }
  }
  return { comp: 'none', payload: raw };
}

export function maybeDecompress(buf, comp) {
  if (comp === 'deflate') {
    return zlib.inflateRawSync(buf, { maxOutputLength: MAX_DECOMPRESSED_BYTES }).toString('utf8');
  }
  if (comp === 'none' || !comp) {
    return buf.toString('utf8');
  }
  throw new Error(`Unsupported compression mode: ${comp}`);
}

// ------------------------------------------------------------ RFC 6238 TOTP

export function base32Encode(buf) {
  let bits = '';
  for (const byte of buf) {
    bits += byte.toString(2).padStart(8, '0');
  }
  let out = '';
  for (let i = 0; i < bits.length; i += 5) {
    const chunk = bits.slice(i, i + 5).padEnd(5, '0');
    out += BASE32_ALPHABET[parseInt(chunk, 2)];
  }
  return out;
}

export function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  if (!clean) return Buffer.alloc(0);
  let bits = '';
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

export function computeTotpCode(base32Secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const key = base32Decode(base32Secret);
  if (!key.length) throw new Error('Invalid Base32 TOTP secret.');
  const step = Math.floor(timestampSec / 30);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step), 0);
  const digest = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code = (
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)
  ) % 1000000;
  return String(code).padStart(6, '0');
}

export function makeOtpAuthUri(secretBase32, issuer = 'AgentBridge', account = 'admin') {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function randomHex(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
