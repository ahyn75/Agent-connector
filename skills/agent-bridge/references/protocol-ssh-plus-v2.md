# SSH+ v2 Protocol Specification

AgentBridge `SSH+ v2` upgrades the original single-sided SSH+ design with full mutual authentication, compression, rekeying, stealth 404 cloaking, and tamper-evident audit logging.

## Handshake (`auth.challenge` → `auth.open`)

1. Client sends `key_id` (OpenSSH SHA-256 fingerprint), 32-byte `client_nonce`, and ephemeral ECDH `prime256v1` public key.
2. Server validates `key_id` against `_vault/authorized_keys` (checking `from` CIDR and `expires`), generates its own ephemeral ECDH `prime256v1` keypair + 32-byte `server_nonce` + `challenge_id`.
3. Server signs the KEX transcript with its persistent Host Key (`_vault/host_key.json`) and returns `server_host_sig`, `host_key_openssh`, and `host_key_fingerprint`.
4. Client verifies `server_host_sig` and checks `host_key_fingerprint` against `.agent-bridge/known_hosts.json` (aborting immediately with `HOST_KEY_MISMATCH` on any tampering).
5. Client signs the same KEX transcript with its private key and calls `auth.open`.
6. Both sides derive `c2s_key`, `s2c_key`, and `proof_key` via `HKDF-SHA256(shared_secret, sha256(transcript))`.
7. Server returns `session_id` and `server_proof = base64(HMAC-SHA256(session_id, proof_key))`, which the client verifies.

## Per-Packet Wire Format (`ssh_plus: "v2"`)

- Optional raw DEFLATE compression (`comp: "deflate"`) when JSON > 512 bytes (16 MB decompression bomb cap).
- Encrypted with `AES-256-GCM` (12-byte IV, 16-byte tag, AAD binds `session_id`, `seq`, and `comp`).
- Detached long-term asymmetric signature (`AGENTBRIDGE-PKT-V2`) verified **before** decryption.
- Strict monotonic sequence number (`last_seq + 1`) enforced under `flock(LOCK_EX)`.
- Live `_vault/authorized_keys` check on every packet: removing a line kills active sessions instantly with `401 key_revoked`.

## Key Options in `_vault/authorized_keys`

```text
scopes="read,logs,sql_read",jail="wp-content/themes/mytheme",from="203.0.113.0/24",expires="2027-12-31T23:59:59Z",totp="required" ecdsa-sha2-nistp256 AAAA... laptop
```

## Security Guarantees vs Standard SSH

| Feature | Standard SSH | AgentBridge SSH+ v2 |
| --- | --- | --- |
| Works on cPanel/DirectAdmin without SSH port | No | Yes (HTTPS/443) |
| Mutual Auth + Host Key Pinning (`known_hosts`) | Yes | Yes |
| Ephemeral ECDH PFS + AES-256-GCM (survives CDN/Cloudflare) | N/A | Yes (End-to-End) |
| Detached Per-Packet Asymmetric Signature (Dual Proof) | No | Yes |
| Instant Mid-Session Key Revocation | Manual kill | Yes (next packet) |
| Per-Key `jail` + `scopes` + `from` + `expires` + `totp` | Limited | Native |
| Stealth 404 Knock Cloaking + Fail2Ban | External tools | Built-in |
| Hash-Chained Tamper-Evident Audit Log | No | Yes (`ops.audit_verify`) |
