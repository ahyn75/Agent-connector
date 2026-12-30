<?php

declare(strict_types=1);

if (
    php_sapi_name() !== 'cli'
    && realpath(__FILE__) === realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? ''))
) {
    http_response_code(403);
    exit('Forbidden');
}

/**
 * AgentBridge SSH+ v2 — Standalone Shared-Hosting Engine (PHP 8.1+ compatible)
 *
 * Zero external dependencies. Zero framework bootstrap.
 * Drop the folder into any shared host (cPanel / DirectAdmin / Plesk / FTP)
 * and connect with stronger-than-SSH mutual authentication, PFS, compression,
 * chunked transfer, pure-PHP ZIP, atomic releases, SQL auto-discovery,
 * smart shell / PHP runtime, and tamper-evident hash-chained audit logs.
 */

final class AgentBridgeException extends RuntimeException
{
    public function __construct(
        public readonly int $httpStatus,
        public readonly string $errorCode,
        string $message = '',
        public readonly array $details = []
    ) {
        parent::__construct($message !== '' ? $message : $errorCode, $httpStatus);
    }
}

final class AgentBridgeEnv
{
    /** @var array<string, string> */
    private array $values = [];
    private ?string $loadedFile = null;

    /**
     * @param array<string, mixed> $overrides
     */
    public function __construct(string $vaultDir, string $projectRoot, array $overrides = [], ?string $envFile = null)
    {
        $candidates = [];
        if ($envFile !== null && $envFile !== '') {
            $candidates[] = $envFile;
        }
        $candidates[] = rtrim(str_replace('\\', '/', $vaultDir), '/') . '/.hub.env';
        $candidates[] = rtrim(str_replace('\\', '/', $projectRoot), '/') . '/data/.env';

        foreach ($candidates as $file) {
            if (is_file($file) && is_readable($file)) {
                $this->loadedFile = $file;
                $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
                if (is_array($lines)) {
                    foreach ($lines as $line) {
                        $line = trim($line);
                        if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
                            continue;
                        }
                        [$key, $val] = array_map('trim', explode('=', $line, 2));
                        if ($key === '') {
                            continue;
                        }
                        if (
                            strlen($val) >= 2
                            && (
                                ($val[0] === '"' && $val[strlen($val) - 1] === '"')
                                || ($val[0] === "'" && $val[strlen($val) - 1] === "'")
                            )
                        ) {
                            $val = substr($val, 1, -1);
                        }
                        $this->values[$key] = $val;
                    }
                }
                break;
            }
        }

        foreach ($overrides as $k => $v) {
            if (is_bool($v)) {
                $this->values[(string) $k] = $v ? 'true' : 'false';
            } elseif ($v === null) {
                unset($this->values[(string) $k]);
            } else {
                $this->values[(string) $k] = (string) $v;
            }
        }
    }

    public function loadedFile(): ?string
    {
        return $this->loadedFile;
    }

    public function get(string $key, ?string $default = null): ?string
    {
        if (array_key_exists($key, $this->values)) {
            return $this->values[$key];
        }
        $serverVal = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);
        if ($serverVal === false || $serverVal === null) {
            return $default;
        }
        return (string) $serverVal;
    }

    public function getBool(string $key, bool $default = false): bool
    {
        $val = $this->get($key);
        if ($val === null || trim($val) === '') {
            return $default;
        }
        $norm = strtolower(trim($val));
        if (in_array($norm, ['1', 'true', 'yes', 'on'], true)) {
            return true;
        }
        if (in_array($norm, ['0', 'false', 'no', 'off'], true)) {
            return false;
        }
        return $default;
    }

    public function getInt(string $key, int $default, int $min = 0, int $max = PHP_INT_MAX): int
    {
        $val = $this->get($key);
        if ($val === null || trim($val) === '' || !is_numeric($val)) {
            return $default;
        }
        return max($min, min($max, (int) $val));
    }

    /** @return list<string> */
    public function getList(string $key, array $default = []): array
    {
        $val = $this->get($key);
        if ($val === null || trim($val) === '') {
            return $default;
        }
        return array_values(array_filter(array_map('trim', explode(',', $val)), static fn(string $s): bool => $s !== ''));
    }

    /** @return array<string, string> */
    public function allFileKeys(): array
    {
        return $this->values;
    }
}

final class AgentBridgeUtil
{
    public const MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024;
    public const COMPRESS_THRESHOLD_BYTES = 512;

    public static function normalizeRelPath(string $path): string
    {
        $path = str_replace(['\\', "\0"], ['/', ''], trim($path));
        $path = ltrim($path, '/');
        if ($path === '' || $path === '.') {
            return '';
        }
        $clean = [];
        foreach (explode('/', $path) as $part) {
            if ($part === '' || $part === '.') {
                continue;
            }
            if ($part === '..') {
                throw new AgentBridgeException(400, 'invalid_path', 'Path traversal is not allowed.');
            }
            $clean[] = $part;
        }
        return implode('/', $clean);
    }

    public static function isPlaceholderSecret(string $secret): bool
    {
        $s = strtolower(trim($secret));
        if ($s === '') {
            return true;
        }
        foreach (['change_me', 'default_secret', 'replace_with', 'your_', 'example', 'changeme', 'secret_here'] as $bad) {
            if (str_contains($s, $bad)) {
                return true;
            }
        }
        return false;
    }

    public static function ipMatchesAllowlist(string $ip, array $allowlist): bool
    {
        if ($allowlist === []) {
            return true;
        }
        $ipBin = @inet_pton($ip);
        if ($ipBin === false) {
            return false;
        }
        foreach ($allowlist as $rule) {
            $rule = trim((string) $rule);
            if ($rule === '' || $rule === '*') {
                return true;
            }
            if (str_contains($rule, '/')) {
                [$subnet, $bitsRaw] = explode('/', $rule, 2);
                $subnetBin = @inet_pton(trim($subnet));
                if ($subnetBin === false || strlen($subnetBin) !== strlen($ipBin) || !ctype_digit(trim($bitsRaw))) {
                    continue;
                }
                $bits = (int) trim($bitsRaw);
                if ($bits < 0 || $bits > strlen($ipBin) * 8) {
                    continue;
                }
                $fullBytes = intdiv($bits, 8);
                $remBits = $bits % 8;
                if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
                    continue;
                }
                if ($remBits > 0) {
                    $mask = (0xFF << (8 - $remBits)) & 0xFF;
                    if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subnetBin[$fullBytes]) & $mask)) {
                        continue;
                    }
                }
                return true;
            }
            $ruleBin = @inet_pton($rule);
            if ($ruleBin !== false && $ruleBin === $ipBin) {
                return true;
            }
        }
        return false;
    }

    public static function header(array $headers, string $name): string
    {
        $needle = strtolower($name);
        foreach ($headers as $k => $v) {
            if (strtolower((string) $k) === $needle) {
                return trim((string) $v);
            }
        }
        return '';
    }

    /** @return array<string, string> */
    public static function collectHeaders(): array
    {
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (!is_string($key) || !is_string($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($key, 5)))] = $value;
            } elseif (in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true)) {
                $headers[strtolower(str_replace('_', '-', $key))] = $value;
            }
        }
        if (function_exists('getallheaders')) {
            $raw = @getallheaders();
            if (is_array($raw)) {
                foreach ($raw as $k => $v) {
                    $lk = strtolower((string) $k);
                    if (!isset($headers[$lk]) || $headers[$lk] === '') {
                        $headers[$lk] = (string) $v;
                    }
                }
            }
        }
        if ((!isset($headers['authorization']) || $headers['authorization'] === '') && isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            $headers['authorization'] = (string) $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
        }
        if ((!isset($headers['x-agent-knock']) || $headers['x-agent-knock'] === '') && isset($_SERVER['REDIRECT_HTTP_X_AGENT_KNOCK'])) {
            $headers['x-agent-knock'] = (string) $_SERVER['REDIRECT_HTTP_X_AGENT_KNOCK'];
        }
        return $headers;
    }

    public static function validatePhpSyntax(string $content): void
    {
        try {
            token_get_all($content, TOKEN_PARSE);
        } catch (ParseError $e) {
            throw new AgentBridgeException(
                422,
                'php_syntax_error',
                'PHP syntax error on line ' . $e->getLine() . ': ' . $e->getMessage(),
                ['line' => $e->getLine(), 'detail' => $e->getMessage()]
            );
        }
    }

    public static function redactSecrets(string $text): string
    {
        $text = (string) preg_replace('/(Bearer\s+)[A-Za-z0-9._\-+\/=]{8,}/i', '$1[REDACTED]', $text);
        $text = (string) preg_replace(
            '/((?:password|passwd|password_hash|pass_hash|db_pass|db_password|secret|secret_key|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|x-agent-key|x-agent-knock|x-agent-signature|x-webhook-secret)\s*["\']?\s*[:=]\s*["\']?)([^\s"\',;&}]{3,})/i',
            '$1[REDACTED]',
            $text
        );
        $text = (string) preg_replace(
            '/((?:otp|otp_code|verify_code|verification_code)\s*["\']?\s*[:=]\s*["\']?)(\d{4,8})/i',
            '$1[REDACTED]',
            $text
        );
        return $text;
    }

    public static function ensureDir(string $dir, int $mode = 0750): void
    {
        if (!is_dir($dir) && !@mkdir($dir, $mode, true) && !is_dir($dir)) {
            throw new AgentBridgeException(500, 'mkdir_failed', 'Unable to create directory: ' . basename($dir));
        }
    }

    public static function atomicWrite(string $targetPath, string $content): void
    {
        $dir = dirname($targetPath);
        self::ensureDir($dir);
        $tmp = $dir . '/.ab_tmp_' . bin2hex(random_bytes(8));
        $written = @file_put_contents($tmp, $content, LOCK_EX);
        if ($written === false || $written !== strlen($content)) {
            @unlink($tmp);
            throw new AgentBridgeException(500, 'write_failed', 'Failed to write temporary file.');
        }
        if (is_file($targetPath)) {
            $perms = @fileperms($targetPath);
            if ($perms !== false) {
                @chmod($tmp, $perms & 0777);
            }
        }
        if (!@rename($tmp, $targetPath)) {
            @unlink($tmp);
            throw new AgentBridgeException(500, 'rename_failed', 'Failed to atomically move file into place.');
        }
    }

    public static function invalidateOpcache(string $path): void
    {
        if (function_exists('opcache_invalidate') && str_ends_with(strtolower($path), '.php')) {
            @opcache_invalidate($path, true);
        }
    }

    public static function jsonEncode(mixed $data): string
    {
        return (string) json_encode(
            $data,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
        );
    }

    public static function isLikelyBinary(string $sample): bool
    {
        return str_contains($sample, "\0");
    }

    public static function generateId(string $prefix = ''): string
    {
        return $prefix . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(6));
    }

    /** @return array{comp: string, payload: string} */
    public static function maybeCompress(string $utf8): array
    {
        if (strlen($utf8) > self::COMPRESS_THRESHOLD_BYTES && function_exists('gzdeflate')) {
            $deflated = @gzdeflate($utf8, 6);
            if (is_string($deflated) && strlen($deflated) < strlen($utf8)) {
                return ['comp' => 'deflate', 'payload' => $deflated];
            }
        }
        return ['comp' => 'none', 'payload' => $utf8];
    }

    public static function maybeDecompress(string $bytes, string $comp): string
    {
        if ($comp === 'deflate') {
            if (!function_exists('gzinflate')) {
                throw new AgentBridgeException(500, 'zlib_missing', 'zlib extension is required for deflate decompression.');
            }
            $out = @gzinflate($bytes, self::MAX_DECOMPRESSED_BYTES);
            if ($out === false) {
                throw new AgentBridgeException(400, 'decompress_failed', 'Failed to inflate compressed payload or payload exceeded limit.');
            }
            return $out;
        }
        if ($comp === 'none' || $comp === '') {
            return $bytes;
        }
        throw new AgentBridgeException(400, 'unsupported_comp', 'Unsupported compression algorithm: ' . $comp);
    }

    /** @return array<string, string> */
    public static function opensslConfigOpts(): array
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            $envConf = getenv('OPENSSL_CONF');
            if ($envConf !== false && $envConf !== '' && is_file($envConf)) {
                return ['config' => $envConf];
            }
            $candidates = [
                dirname(PHP_BINARY) . '/extras/ssl/openssl.cnf',
                dirname(PHP_BINARY) . '/openssl.cnf',
            ];
            $caFile = (string) ini_get('openssl.cafile');
            if ($caFile !== '') {
                $candidates[] = dirname($caFile) . '/openssl.cnf';
            }
            foreach ($candidates as $cnf) {
                if (is_file($cnf)) {
                    return ['config' => $cnf];
                }
            }
        }
        return [];
    }

    public static function disabledFunctions(): array
    {
        $raw = (string) ini_get('disable_functions');
        if (trim($raw) === '') {
            return [];
        }
        return array_values(array_filter(array_map('strtolower', array_map('trim', explode(',', $raw)))));
    }

    public static function isFunctionCallable(string $fn): bool
    {
        return function_exists($fn) && !in_array(strtolower($fn), self::disabledFunctions(), true);
    }

    public static function emitStealth404(): never
    {
        http_response_code(404);
        header('Content-Type: text/html; charset=iso-8859-1');
        header('Cache-Control: no-store');
        echo "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n"
            . "<html><head>\n<title>404 Not Found</title>\n</head><body>\n"
            . "<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n"
            . "</body></html>\n";
        exit;
    }

    public static function computeUnifiedPreview(string $old, string $new, string $relPath, int $maxLines = 80): string
    {
        $oldLines = preg_split('/\r?\n/', $old) ?: [];
        $newLines = preg_split('/\r?\n/', $new) ?: [];
        $out = ["--- a/{$relPath}", "+++ b/{$relPath}"];
        $max = max(count($oldLines), count($newLines));
        $emitted = 0;
        for ($i = 0; $i < $max && $emitted < $maxLines; $i++) {
            $o = $oldLines[$i] ?? null;
            $n = $newLines[$i] ?? null;
            if ($o !== $n) {
                if ($o !== null) {
                    $out[] = "-L" . ($i + 1) . ": " . $o;
                    $emitted++;
                }
                if ($n !== null && $emitted < $maxLines) {
                    $out[] = "+L" . ($i + 1) . ": " . $n;
                    $emitted++;
                }
            }
        }
        if ($emitted >= $maxLines) {
            $out[] = "... (preview truncated)";
        }
        return implode("\n", $out);
    }
}

/**
 * OpenSSH-compatible asymmetric keys + Server Host Key management.
 */
final class AgentBridgeSshKeys
{
    private const P256_SPKI_PREFIX_HEX = '3059301306072a8648ce3d020106082a8648ce3d030107034200';
    private const P384_SPKI_PREFIX_HEX = '3076301006072a8648ce3d020106052b81040022036200';
    private const ED25519_SPKI_PREFIX_HEX = '302a300506032b6570032100';
    private const ED25519_PKCS8_PREFIX_HEX = '302e020100300506032b657004220420';
    private const RSA_ALG_ID_HEX = '300d06092a864886f70d0101010500';

    public static function sshPackString(string $s): string
    {
        return pack('N', strlen($s)) . $s;
    }

    public static function sshUnpackString(string $blob, int &$offset): string
    {
        $total = strlen($blob);
        if ($offset + 4 > $total) {
            throw new AgentBridgeException(400, 'invalid_ssh_key', 'Truncated SSH wire string length.');
        }
        $unpacked = unpack('Nlen', substr($blob, $offset, 4));
        $len = is_array($unpacked) ? (int) ($unpacked['len'] ?? -1) : -1;
        $offset += 4;
        if ($len < 0 || $offset + $len > $total) {
            throw new AgentBridgeException(400, 'invalid_ssh_key', 'Truncated SSH wire string payload.');
        }
        $val = substr($blob, $offset, $len);
        $offset += $len;
        return $val;
    }

    public static function fingerprintFromWire(string $wireBlob): string
    {
        return 'SHA256:' . rtrim(base64_encode(hash('sha256', $wireBlob, true)), '=');
    }

    private static function derLen(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $bin = '';
        $tmp = $len;
        while ($tmp > 0) {
            $bin = chr($tmp & 0xFF) . $bin;
            $tmp >>= 8;
        }
        return chr(0x80 | strlen($bin)) . $bin;
    }

    private static function derSeq(string $content): string
    {
        return "\x30" . self::derLen(strlen($content)) . $content;
    }

    private static function derBitString(string $content): string
    {
        $payload = "\x00" . $content;
        return "\x03" . self::derLen(strlen($payload)) . $payload;
    }

    private static function derInt(string $rawBytes): string
    {
        $stripped = ltrim($rawBytes, "\x00");
        if ($stripped === '') {
            $stripped = "\x00";
        }
        if ((ord($stripped[0]) & 0x80) !== 0) {
            $stripped = "\x00" . $stripped;
        }
        return "\x02" . self::derLen(strlen($stripped)) . $stripped;
    }

    private static function sshMpint(string $rawBytes): string
    {
        $stripped = ltrim($rawBytes, "\x00");
        if ($stripped === '') {
            return '';
        }
        return (ord($stripped[0]) & 0x80) !== 0 ? ("\x00" . $stripped) : $stripped;
    }

    private static function derToPem(string $der, string $label): string
    {
        return "-----BEGIN {$label}-----\n"
            . chunk_split(base64_encode($der), 64, "\n")
            . "-----END {$label}-----\n";
    }

    public static function normalizeAlgo(string $algo): string
    {
        return match (strtolower(trim($algo))) {
            'p256', 'nistp256', 'ecdsa-p256', 'ecdsa-sha2-nistp256' => 'ecdsa-sha2-nistp256',
            'p384', 'nistp384', 'ecdsa-p384', 'ecdsa-sha2-nistp384' => 'ecdsa-sha2-nistp384',
            'rsa', 'ssh-rsa', 'rsa-sha2-512' => 'ssh-rsa',
            'ed25519', 'ssh-ed25519' => 'ssh-ed25519',
            default => throw new AgentBridgeException(400, 'unsupported_key_algo', 'Unsupported key algorithm: ' . $algo),
        };
    }

    /** @return array{algo: string, private_key: string, public_openssh: string, public_pem: string|null, fingerprint: string} */
    public static function generateKeypair(string $algo = 'ecdsa-sha2-nistp256', string $comment = 'agent-bridge'): array
    {
        $normAlgo = self::normalizeAlgo($algo);
        $cleanComment = preg_replace('/[\r\n]+/', ' ', trim($comment)) ?: 'agent-bridge';
        $sslOpts = AgentBridgeUtil::opensslConfigOpts();

        if ($normAlgo === 'ssh-ed25519') {
            if (extension_loaded('sodium')) {
                $kp = sodium_crypto_sign_keypair();
                $sk = sodium_crypto_sign_secretkey($kp);
                $pk = sodium_crypto_sign_publickey($kp);
                $wire = self::sshPackString('ssh-ed25519') . self::sshPackString($pk);
                return [
                    'algo' => 'ssh-ed25519',
                    'private_key' => base64_encode($sk),
                    'public_openssh' => 'ssh-ed25519 ' . base64_encode($wire) . ' ' . $cleanComment,
                    'public_pem' => self::derToPem(hex2bin(self::ED25519_SPKI_PREFIX_HEX) . $pk, 'PUBLIC KEY'),
                    'fingerprint' => self::fingerprintFromWire($wire),
                ];
            }
            if (defined('OPENSSL_KEYTYPE_ED25519')) {
                $res = @openssl_pkey_new($sslOpts + ['private_key_type' => OPENSSL_KEYTYPE_ED25519]);
                if ($res !== false) {
                    $privPem = '';
                    @openssl_pkey_export($res, $privPem, null, $sslOpts);
                    $details = openssl_pkey_get_details($res);
                    $rawPub = $details['ed25519']['x'] ?? null;
                    if (!is_string($rawPub) || strlen($rawPub) !== 32) {
                        $pubPem = (string) ($details['key'] ?? '');
                        $b64Body = preg_replace('/-----(BEGIN|END) PUBLIC KEY-----|\s+/', '', $pubPem);
                        $der = base64_decode((string) $b64Body, true) ?: '';
                        if (strlen($der) >= 32) {
                            $rawPub = substr($der, -32);
                        }
                    }
                    if (is_string($rawPub) && strlen($rawPub) === 32 && $privPem !== '') {
                        $wire = self::sshPackString('ssh-ed25519') . self::sshPackString($rawPub);
                        return [
                            'algo' => 'ssh-ed25519',
                            'private_key' => $privPem,
                            'public_openssh' => 'ssh-ed25519 ' . base64_encode($wire) . ' ' . $cleanComment,
                            'public_pem' => (string) ($details['key'] ?? ''),
                            'fingerprint' => self::fingerprintFromWire($wire),
                        ];
                    }
                }
            }
            throw new AgentBridgeException(500, 'ed25519_unsupported', 'Host PHP lacks sodium/OpenSSL Ed25519 support. Use p256 instead.');
        }

        if ($normAlgo === 'ecdsa-sha2-nistp256' || $normAlgo === 'ecdsa-sha2-nistp384') {
            $is384 = $normAlgo === 'ecdsa-sha2-nistp384';
            $curve = $is384 ? 'secp384r1' : 'prime256v1';
            $curveName = $is384 ? 'nistp384' : 'nistp256';
            $coordLen = $is384 ? 48 : 32;

            $res = @openssl_pkey_new($sslOpts + ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
            if ($res === false) {
                throw new AgentBridgeException(500, 'keygen_failed', 'OpenSSL EC key generation failed.');
            }
            $privPem = '';
            if (!@openssl_pkey_export($res, $privPem, null, $sslOpts)) {
                throw new AgentBridgeException(500, 'key_export_failed', 'OpenSSL EC private key export failed.');
            }
            $details = openssl_pkey_get_details($res);
            $x = str_pad(ltrim((string) ($details['ec']['x'] ?? ''), "\x00"), $coordLen, "\x00", STR_PAD_LEFT);
            $y = str_pad(ltrim((string) ($details['ec']['y'] ?? ''), "\x00"), $coordLen, "\x00", STR_PAD_LEFT);
            $point = "\x04" . substr($x, -$coordLen) . substr($y, -$coordLen);
            $wire = self::sshPackString($normAlgo) . self::sshPackString($curveName) . self::sshPackString($point);
            return [
                'algo' => $normAlgo,
                'private_key' => $privPem,
                'public_openssh' => $normAlgo . ' ' . base64_encode($wire) . ' ' . $cleanComment,
                'public_pem' => (string) $details['key'],
                'fingerprint' => self::fingerprintFromWire($wire),
            ];
        }

        // ssh-rsa 4096
        $res = @openssl_pkey_new($sslOpts + ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 4096]);
        if ($res === false) {
            throw new AgentBridgeException(500, 'keygen_failed', 'OpenSSL RSA key generation failed.');
        }
        $privPem = '';
        if (!@openssl_pkey_export($res, $privPem, null, $sslOpts)) {
            throw new AgentBridgeException(500, 'key_export_failed', 'OpenSSL RSA private key export failed.');
        }
        $details = openssl_pkey_get_details($res);
        $wire = self::sshPackString('ssh-rsa')
            . self::sshPackString(self::sshMpint((string) $details['rsa']['e']))
            . self::sshPackString(self::sshMpint((string) $details['rsa']['n']));
        return [
            'algo' => 'ssh-rsa',
            'private_key' => $privPem,
            'public_openssh' => 'ssh-rsa ' . base64_encode($wire) . ' ' . $cleanComment,
            'public_pem' => (string) $details['key'],
            'fingerprint' => self::fingerprintFromWire($wire),
        ];
    }

    /** @return array<string, mixed> */
    public static function parseAuthorizedKeyLine(string $line): array
    {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            throw new AgentBridgeException(400, 'empty_key_line', 'Empty or comment key line.');
        }

        $knownTypes = ['ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ssh-rsa', 'ssh-ed25519'];
        $options = [];
        $rest = $trimmed;

        $firstToken = preg_split('/\s+/', $rest, 2)[0] ?? '';
        if (!in_array($firstToken, $knownTypes, true)) {
            $len = strlen($rest);
            $i = 0;
            while ($i < $len) {
                $key = '';
                while ($i < $len && $rest[$i] !== '=' && $rest[$i] !== ',' && !ctype_space($rest[$i])) {
                    $key .= $rest[$i++];
                }
                if ($key === '') {
                    break;
                }
                $val = 'true';
                if ($i < $len && $rest[$i] === '=') {
                    $i++;
                    if ($i < $len && $rest[$i] === '"') {
                        $i++;
                        $val = '';
                        while ($i < $len && $rest[$i] !== '"') {
                            if ($rest[$i] === '\\' && $i + 1 < $len) {
                                $i++;
                            }
                            $val .= $rest[$i++];
                        }
                        if ($i < $len && $rest[$i] === '"') {
                            $i++;
                        }
                    } else {
                        $val = '';
                        while ($i < $len && $rest[$i] !== ',' && !ctype_space($rest[$i])) {
                            $val .= $rest[$i++];
                        }
                    }
                }
                $options[strtolower($key)] = $val;
                if ($i < $len && $rest[$i] === ',') {
                    $i++;
                    continue;
                }
                while ($i < $len && ctype_space($rest[$i])) {
                    $i++;
                }
                break;
            }
            $rest = substr($rest, $i);
        }

        $parts = preg_split('/\s+/', trim($rest), 3);
        if (!is_array($parts) || count($parts) < 2) {
            throw new AgentBridgeException(400, 'invalid_ssh_key', 'Malformed authorized_keys line.');
        }

        $type = $parts[0];
        $b64 = $parts[1];
        $comment = isset($parts[2]) ? trim($parts[2]) : '';
        if (!in_array($type, $knownTypes, true)) {
            throw new AgentBridgeException(400, 'unsupported_key_algo', 'Unsupported OpenSSH key type: ' . $type);
        }
        $wire = base64_decode($b64, true);
        if ($wire === false || $wire === '') {
            throw new AgentBridgeException(400, 'invalid_ssh_key', 'Invalid base64 SSH key blob.');
        }
        $offset = 0;
        if (self::sshUnpackString($wire, $offset) !== $type) {
            throw new AgentBridgeException(400, 'invalid_ssh_key', 'SSH key type mismatch.');
        }

        $publicPem = null;
        $ed25519Pub = null;
        if ($type === 'ecdsa-sha2-nistp256') {
            $curve = self::sshUnpackString($wire, $offset);
            $point = self::sshUnpackString($wire, $offset);
            if ($curve !== 'nistp256' || strlen($point) !== 65 || $point[0] !== "\x04") {
                throw new AgentBridgeException(400, 'invalid_ssh_key', 'Invalid nistp256 EC public point.');
            }
            $publicPem = self::derToPem(hex2bin(self::P256_SPKI_PREFIX_HEX) . $point, 'PUBLIC KEY');
        } elseif ($type === 'ecdsa-sha2-nistp384') {
            $curve = self::sshUnpackString($wire, $offset);
            $point = self::sshUnpackString($wire, $offset);
            if ($curve !== 'nistp384' || strlen($point) !== 97 || $point[0] !== "\x04") {
                throw new AgentBridgeException(400, 'invalid_ssh_key', 'Invalid nistp384 EC public point.');
            }
            $publicPem = self::derToPem(hex2bin(self::P384_SPKI_PREFIX_HEX) . $point, 'PUBLIC KEY');
        } elseif ($type === 'ssh-rsa') {
            $eMpint = self::sshUnpackString($wire, $offset);
            $nMpint = self::sshUnpackString($wire, $offset);
            if (strlen(ltrim($nMpint, "\x00")) < 256) {
                throw new AgentBridgeException(400, 'weak_rsa_key', 'RSA public keys must be at least 2048 bits.');
            }
            $rsaSeq = self::derSeq(self::derInt($nMpint) . self::derInt($eMpint));
            $publicPem = self::derToPem(self::derSeq(hex2bin(self::RSA_ALG_ID_HEX) . self::derBitString($rsaSeq)), 'PUBLIC KEY');
        } elseif ($type === 'ssh-ed25519') {
            $pub = self::sshUnpackString($wire, $offset);
            if (strlen($pub) !== 32) {
                throw new AgentBridgeException(400, 'invalid_ssh_key', 'Invalid Ed25519 public key length.');
            }
            $ed25519Pub = $pub;
            $publicPem = self::derToPem(hex2bin(self::ED25519_SPKI_PREFIX_HEX) . $pub, 'PUBLIC KEY');
        }

        if ($offset !== strlen($wire)) {
            throw new AgentBridgeException(400, 'invalid_ssh_key', 'Trailing bytes in SSH key blob.');
        }

        return [
            'algo' => $type,
            'fingerprint' => self::fingerprintFromWire($wire),
            'comment' => $comment,
            'public_pem' => $publicPem,
            'ed25519_pub' => $ed25519Pub,
            'options' => $options,
            'raw_openssh' => $type . ' ' . $b64 . ($comment !== '' ? ' ' . $comment : ''),
        ];
    }

    /** @return array<string, array<string, mixed>> */
    public static function loadAuthorizedKeys(string $vaultDir, AgentBridgeEnv $env): array
    {
        $lines = [];
        $authFile = rtrim(str_replace('\\', '/', $vaultDir), '/') . '/authorized_keys';
        if (is_file($authFile) && is_readable($authFile)) {
            $fileLines = @file($authFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if (is_array($fileLines)) {
                $lines = array_merge($lines, $fileLines);
            }
        }
        $envRaw = (string) ($env->get('AGENT_HUB_AUTHORIZED_KEYS', '') ?? '');
        if (trim($envRaw) !== '') {
            $buf = '';
            $inQuote = false;
            $len = strlen($envRaw);
            for ($i = 0; $i < $len; $i++) {
                $ch = $envRaw[$i];
                if ($ch === '"' && ($i === 0 || $envRaw[$i - 1] !== '\\')) {
                    $inQuote = !$inQuote;
                    $buf .= $ch;
                    continue;
                }
                if (!$inQuote && ($ch === "\n" || $ch === "\r" || $ch === ';')) {
                    if (trim($buf) !== '') {
                        $lines[] = $buf;
                    }
                    $buf = '';
                    continue;
                }
                $buf .= $ch;
            }
            if (trim($buf) !== '') {
                $lines[] = $buf;
            }
        }
        $keys = [];
        foreach ($lines as $line) {
            $t = trim($line);
            if ($t === '' || str_starts_with($t, '#')) {
                continue;
            }
            try {
                $parsed = self::parseAuthorizedKeyLine($t);
                $keys[$parsed['fingerprint']] = $parsed;
            } catch (AgentBridgeException) {
            }
        }
        return $keys;
    }

    /** @return array{algo: string, private_key: string, public_openssh: string, fingerprint: string} */
    public static function loadOrCreateHostKey(string $vaultDir): array
    {
        $hostKeyFile = rtrim(str_replace('\\', '/', $vaultDir), '/') . '/host_key.json';
        if (is_file($hostKeyFile) && is_readable($hostKeyFile)) {
            $decoded = json_decode((string) @file_get_contents($hostKeyFile), true);
            if (
                is_array($decoded)
                && !empty($decoded['algo'])
                && !empty($decoded['private_key'])
                && !empty($decoded['public_openssh'])
                && !empty($decoded['fingerprint'])
            ) {
                return [
                    'algo' => (string) $decoded['algo'],
                    'private_key' => (string) $decoded['private_key'],
                    'public_openssh' => (string) $decoded['public_openssh'],
                    'fingerprint' => (string) $decoded['fingerprint'],
                ];
            }
        }
        $kp = self::generateKeypair('ecdsa-sha2-nistp256', 'agentbridge-host');
        $record = [
            'algo' => $kp['algo'],
            'fingerprint' => $kp['fingerprint'],
            'public_openssh' => $kp['public_openssh'],
            'private_key' => $kp['private_key'],
            'created_at' => gmdate('c'),
        ];
        AgentBridgeUtil::ensureDir($vaultDir);
        AgentBridgeUtil::atomicWrite($hostKeyFile, AgentBridgeUtil::jsonEncode($record) . "\n");
        @chmod($hostKeyFile, 0600);
        return [
            'algo' => $kp['algo'],
            'private_key' => $kp['private_key'],
            'public_openssh' => $kp['public_openssh'],
            'fingerprint' => $kp['fingerprint'],
        ];
    }

    public static function sign(string $algo, string $privateKey, string $message): string
    {
        $normAlgo = self::normalizeAlgo($algo);
        if ($normAlgo === 'ssh-ed25519') {
            if (extension_loaded('sodium') && !str_contains($privateKey, 'BEGIN ')) {
                $sk = base64_decode($privateKey, true);
                if ($sk !== false && strlen($sk) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
                    return base64_encode(sodium_crypto_sign_detached($message, $sk));
                }
            }
            $privPem = str_contains($privateKey, 'BEGIN ')
                ? $privateKey
                : self::derToPem(hex2bin(self::ED25519_PKCS8_PREFIX_HEX) . substr((string) base64_decode($privateKey, true), 0, 32), 'PRIVATE KEY');
            $sig = '';
            if (@openssl_sign($message, $sig, $privPem, 0)) {
                return base64_encode($sig);
            }
            throw new AgentBridgeException(500, 'sign_failed', 'Ed25519 signing failed on this PHP build.');
        }

        $opensslAlgo = match ($normAlgo) {
            'ecdsa-sha2-nistp256' => OPENSSL_ALGO_SHA256,
            'ecdsa-sha2-nistp384' => OPENSSL_ALGO_SHA384,
            'ssh-rsa' => OPENSSL_ALGO_SHA512,
        };
        $sig = '';
        if (!@openssl_sign($message, $sig, $privateKey, $opensslAlgo)) {
            throw new AgentBridgeException(500, 'sign_failed', 'OpenSSL signing failed.');
        }
        return base64_encode($sig);
    }

    public static function verify(array $parsedPubKey, string $message, string $sigB64): bool
    {
        $sig = base64_decode($sigB64, true);
        if ($sig === false || $sig === '') {
            return false;
        }
        $algo = (string) ($parsedPubKey['algo'] ?? '');
        if ($algo === 'ssh-ed25519') {
            if (extension_loaded('sodium') && isset($parsedPubKey['ed25519_pub']) && is_string($parsedPubKey['ed25519_pub']) && strlen($sig) === SODIUM_CRYPTO_SIGN_BYTES) {
                return sodium_crypto_sign_verify_detached($sig, $message, $parsedPubKey['ed25519_pub']);
            }
            $pubPem = (string) ($parsedPubKey['public_pem'] ?? '');
            if ($pubPem !== '') {
                return @openssl_verify($message, $sig, $pubPem, 0) === 1;
            }
            return false;
        }
        $pubPem = (string) ($parsedPubKey['public_pem'] ?? '');
        if ($pubPem === '') {
            return false;
        }
        $opensslAlgo = match ($algo) {
            'ecdsa-sha2-nistp256' => OPENSSL_ALGO_SHA256,
            'ecdsa-sha2-nistp384' => OPENSSL_ALGO_SHA384,
            'ssh-rsa' => OPENSSL_ALGO_SHA512,
            default => 0,
        };
        return $opensslAlgo !== 0 && @openssl_verify($message, $sig, $pubPem, $opensslAlgo) === 1;
    }
}

final class AgentBridgeTotp
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function base32Decode(string $b32): string
    {
        $clean = strtoupper((string) preg_replace('/[^A-Z2-7]/i', '', $b32));
        if ($clean === '') {
            return '';
        }
        $binary = '';
        for ($i = 0, $len = strlen($clean); $i < $len; $i++) {
            $idx = strpos(self::BASE32_ALPHABET, $clean[$i]);
            if ($idx !== false) {
                $binary .= str_pad(decbin($idx), 5, '0', STR_PAD_LEFT);
            }
        }
        $out = '';
        foreach (str_split($binary, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr((int) bindec($byte));
            }
        }
        return $out;
    }

    public static function computeCode(string $base32Secret, int $timeStep): string
    {
        $secret = self::base32Decode($base32Secret);
        if ($secret === '') {
            throw new AgentBridgeException(500, 'invalid_totp_secret', 'Configured TOTP secret is not valid Base32.');
        }
        $hash = hash_hmac('sha1', pack('J', $timeStep), $secret, true);
        $offset = ord($hash[strlen($hash) - 1]) & 0x0F;
        $truncated = (
            ((ord($hash[$offset]) & 0x7F) << 24)
            | ((ord($hash[$offset + 1]) & 0xFF) << 16)
            | ((ord($hash[$offset + 2]) & 0xFF) << 8)
            | (ord($hash[$offset + 3]) & 0xFF)
        );
        return str_pad((string) ($truncated % 1000000), 6, '0', STR_PAD_LEFT);
    }

    public static function verifyAndConsume(string $base32Secret, string $code, string $actorId, string $runtimeDir, int $now): bool
    {
        $code = trim($code);
        if (!preg_match('/^\d{6}$/', $code)) {
            return false;
        }
        $currentStep = intdiv($now, 30);
        $matchedStep = null;
        foreach ([$currentStep - 1, $currentStep, $currentStep + 1] as $step) {
            if (hash_equals(self::computeCode($base32Secret, $step), $code)) {
                $matchedStep = $step;
                break;
            }
        }
        if ($matchedStep === null) {
            return false;
        }
        $nonceDir = rtrim(str_replace('\\', '/', $runtimeDir), '/') . '/nonces';
        AgentBridgeUtil::ensureDir($nonceDir);
        $fp = @fopen($nonceDir . '/totp_' . hash('sha256', $actorId . ':' . $matchedStep), 'x');
        if ($fp === false) {
            throw new AgentBridgeException(409, 'totp_replayed', 'This TOTP code has already been used. Wait for the next 30-second code.');
        }
        fwrite($fp, (string) $now);
        fclose($fp);
        return true;
    }
}

/**
 * SSH+ v2 Session Manager:
 * - Mutual authentication (server Host Key signs KEX transcript; client key signs KEX transcript)
 * - Ephemeral ECDH (prime256v1) + HKDF-SHA256 + AES-256-GCM (PFS)
 * - Optional raw DEFLATE compression (> 512 bytes) with bomb protection
 * - Dual per-packet proof (AEAD + detached client asymmetric signature)
 * - Strict monotonic sequence numbers + mid-session key rekeying (`auth.rekey`)
 * - Instant mid-session key revocation + per-key `jail`, `scopes`, `from`, `expires`, `totp`
 */
final class AgentBridgeSshSessionManager
{
    private string $challengesDir;
    private string $sessionsDir;
    private string $vaultDir;

    public function __construct(string $runtimeDir, string $vaultDir)
    {
        $base = rtrim(str_replace('\\', '/', $runtimeDir), '/');
        $this->challengesDir = $base . '/challenges';
        $this->sessionsDir = $base . '/sessions';
        $this->vaultDir = rtrim(str_replace('\\', '/', $vaultDir), '/');
    }

    /** @return array{priv: OpenSSLAsymmetricKey, pub_pem: string} */
    public static function generateEcdhKeypair(): array
    {
        $sslOpts = AgentBridgeUtil::opensslConfigOpts();
        $priv = @openssl_pkey_new($sslOpts + ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($priv === false) {
            throw new AgentBridgeException(500, 'ecdh_failed', 'Failed to generate ephemeral ECDH P-256 keypair.');
        }
        $details = openssl_pkey_get_details($priv);
        if (!is_array($details) || !isset($details['key'])) {
            throw new AgentBridgeException(500, 'ecdh_failed', 'Failed to export ephemeral ECDH public key.');
        }
        return ['priv' => $priv, 'pub_pem' => trim((string) $details['key'])];
    }

    public static function deriveSharedSecret(string $peerPubPem, OpenSSLAsymmetricKey $myPriv): string
    {
        $peer = @openssl_pkey_get_public($peerPubPem);
        if ($peer === false) {
            throw new AgentBridgeException(400, 'invalid_eph_pub', 'Invalid ephemeral ECDH public key.');
        }
        $details = openssl_pkey_get_details($peer);
        if (!is_array($details) || ($details['type'] ?? -1) !== OPENSSL_KEYTYPE_EC || (($details['ec']['curve_name'] ?? '') !== 'prime256v1')) {
            throw new AgentBridgeException(400, 'invalid_eph_pub', 'Ephemeral ECDH key must use curve prime256v1.');
        }
        $shared = @openssl_pkey_derive($peer, $myPriv);
        if (!is_string($shared) || strlen($shared) < 16) {
            throw new AgentBridgeException(400, 'ecdh_derive_failed', 'ECDH shared secret derivation failed.');
        }
        return $shared;
    }

    /** @return array{c2s_key: string, s2c_key: string, proof_key: string} */
    public static function deriveSessionKeys(string $sharedSecret, string $transcript): array
    {
        $salt = hash('sha256', $transcript, true);
        return [
            'c2s_key' => hash_hkdf('sha256', $sharedSecret, 32, 'agentbridge-sshplus-v2-c2s', $salt),
            's2c_key' => hash_hkdf('sha256', $sharedSecret, 32, 'agentbridge-sshplus-v2-s2c', $salt),
            'proof_key' => hash_hkdf('sha256', $sharedSecret, 32, 'agentbridge-sshplus-v2-proof', $salt),
        ];
    }

    /** @return array{c2s_key: string, s2c_key: string} */
    public static function deriveRekeyKeys(string $c2sKey, string $s2cKey, string $sessionId, int $seq, string $clientNonceB64, string $serverNonceB64): array
    {
        $salt = hash('sha256', "AGENTBRIDGE-REKEY-V2\n{$sessionId}\n{$seq}\n{$clientNonceB64}\n{$serverNonceB64}", true);
        $ikm = $c2sKey . $s2cKey;
        return [
            'c2s_key' => hash_hkdf('sha256', $ikm, 32, 'agentbridge-sshplus-v2-rekey-c2s', $salt),
            's2c_key' => hash_hkdf('sha256', $ikm, 32, 'agentbridge-sshplus-v2-rekey-s2c', $salt),
        ];
    }

    public static function kexTranscript(
        string $challengeId,
        string $keyFingerprint,
        string $hostKeyFingerprint,
        string $clientNonce,
        string $serverNonce,
        string $clientEphPubPem,
        string $serverEphPubPem
    ): string {
        return implode("\n", [
            'AGENTBRIDGE-SSHPLUS-KEX-V2',
            $challengeId,
            $keyFingerprint,
            $hostKeyFingerprint,
            $clientNonce,
            $serverNonce,
            hash('sha256', trim($clientEphPubPem)),
            hash('sha256', trim($serverEphPubPem)),
        ]);
    }

    public static function packetSignatureTranscript(
        string $sessionId,
        int $seq,
        string $comp,
        string $ivB64,
        string $tagB64,
        string $ciphertextRaw
    ): string {
        return implode("\n", [
            'AGENTBRIDGE-PKT-V2',
            $sessionId,
            (string) $seq,
            $comp,
            $ivB64,
            $tagB64,
            hash('sha256', $ciphertextRaw),
        ]);
    }

    /** @return array{iv: string, tag: string, ciphertext: string} */
    public static function aesGcmEncrypt(string $key32, string $plaintext, string $aad): array
    {
        $iv = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $key32, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ct === false) {
            throw new AgentBridgeException(500, 'encrypt_failed', 'AES-256-GCM encryption failed.');
        }
        return ['iv' => base64_encode($iv), 'tag' => base64_encode($tag), 'ciphertext' => base64_encode($ct)];
    }

    public static function aesGcmDecrypt(string $key32, string $ivB64, string $tagB64, string $ctB64, string $aad): string
    {
        $iv = base64_decode($ivB64, true);
        $tag = base64_decode($tagB64, true);
        $ct = base64_decode($ctB64, true);
        if ($iv === false || strlen($iv) !== 12 || $tag === false || strlen($tag) !== 16 || $ct === false) {
            throw new AgentBridgeException(400, 'invalid_ciphertext', 'Malformed AES-256-GCM envelope fields.');
        }
        $pt = openssl_decrypt($ct, 'aes-256-gcm', $key32, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        if ($pt === false) {
            throw new AgentBridgeException(401, 'decrypt_failed', 'AES-256-GCM authentication failed.');
        }
        return $pt;
    }

    public static function validateKeyPolicy(array $keyEntry, string $ip, int $now): bool
    {
        $opts = isset($keyEntry['options']) && is_array($keyEntry['options']) ? $keyEntry['options'] : [];
        if (!empty($opts['expires'])) {
            $expTs = strtotime((string) $opts['expires']);
            if ($expTs === false || $now > $expTs) {
                return false;
            }
        }
        if (!empty($opts['from'])) {
            $allow = array_values(array_filter(array_map('trim', explode(',', (string) $opts['from']))));
            if ($allow !== [] && !AgentBridgeUtil::ipMatchesAllowlist($ip, $allow)) {
                return false;
            }
        }
        return true;
    }

    public function issueChallenge(array $params, array $authKeys, string $ip, int $now): array
    {
        $keyId = trim((string) ($params['key_id'] ?? ''));
        $clientNonce = trim((string) ($params['client_nonce'] ?? ''));
        $clientEphPub = (string) ($params['client_eph_pub'] ?? '');

        $decodedNonce = base64_decode($clientNonce, true);
        if ($decodedNonce === false || strlen($decodedNonce) < 24 || strlen($decodedNonce) > 64) {
            throw new AgentBridgeException(400, 'invalid_client_nonce', 'client_nonce must encode 24-64 random bytes.');
        }
        if (!isset($authKeys[$keyId]) || !self::validateKeyPolicy($authKeys[$keyId], $ip, $now)) {
            throw new AgentBridgeException(401, 'ssh_auth_failed', 'Authentication failed.');
        }

        $hostKey = AgentBridgeSshKeys::loadOrCreateHostKey($this->vaultDir);
        $serverEcdh = self::generateEcdhKeypair();
        $shared = self::deriveSharedSecret($clientEphPub, $serverEcdh['priv']);

        $challengeId = 'ch_' . bin2hex(random_bytes(16));
        $serverNonce = base64_encode(random_bytes(32));
        $transcript = self::kexTranscript(
            $challengeId,
            $keyId,
            $hostKey['fingerprint'],
            $clientNonce,
            $serverNonce,
            $clientEphPub,
            $serverEcdh['pub_pem']
        );
        $serverHostSig = AgentBridgeSshKeys::sign($hostKey['algo'], $hostKey['private_key'], $transcript);

        $record = [
            'challenge_id' => $challengeId,
            'key_fingerprint' => $keyId,
            'host_key_fingerprint' => $hostKey['fingerprint'],
            'ip' => $ip,
            'client_nonce' => $clientNonce,
            'server_nonce' => $serverNonce,
            'client_eph_pub' => trim($clientEphPub),
            'server_eph_pub' => trim($serverEcdh['pub_pem']),
            'shared_b64' => base64_encode($shared),
            'created_at' => $now,
            'expires_at' => $now + 30,
        ];

        AgentBridgeUtil::ensureDir($this->challengesDir);
        AgentBridgeUtil::atomicWrite($this->challengesDir . '/' . hash('sha256', $challengeId) . '.json', AgentBridgeUtil::jsonEncode($record));
        if (random_int(1, 50) === 1) {
            $this->pruneDir($this->challengesDir, $now);
        }

        return [
            'protocol' => 'ssh_plus_v2',
            'challenge_id' => $challengeId,
            'server_nonce' => $serverNonce,
            'server_eph_pub' => trim($serverEcdh['pub_pem']),
            'host_key_openssh' => $hostKey['public_openssh'],
            'host_key_fingerprint' => $hostKey['fingerprint'],
            'server_host_sig' => $serverHostSig,
            'expires_in' => 30,
        ];
    }

    public function openSession(array $params, array $authKeys, array $serverPermissions, AgentBridgeEnv $env, string $ip, int $now): array
    {
        $challengeId = trim((string) ($params['challenge_id'] ?? ''));
        $keyId = trim((string) ($params['key_id'] ?? ''));
        $signature = trim((string) ($params['signature'] ?? ''));

        if (!preg_match('/^ch_[a-f0-9]{32}$/', $challengeId)) {
            throw new AgentBridgeException(401, 'invalid_or_used_challenge', 'Invalid challenge_id.');
        }

        $chFile = $this->challengesDir . '/' . hash('sha256', $challengeId) . '.json';
        $fp = @fopen($chFile, 'rb');
        if ($fp === false) {
            throw new AgentBridgeException(401, 'invalid_or_used_challenge', 'Challenge expired, unknown, or already consumed.');
        }
        flock($fp, LOCK_EX);
        $raw = (string) stream_get_contents($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
        @unlink($chFile);

        $ch = json_decode($raw, true);
        if (!is_array($ch) || $now > (int) ($ch['expires_at'] ?? 0)) {
            throw new AgentBridgeException(401, 'invalid_or_used_challenge', 'Challenge expired.');
        }
        if ($ip !== (string) ($ch['ip'] ?? '') || $keyId !== (string) ($ch['key_fingerprint'] ?? '')) {
            throw new AgentBridgeException(401, 'ssh_auth_failed', 'Challenge binding mismatch.');
        }
        if (!isset($authKeys[$keyId]) || !self::validateKeyPolicy($authKeys[$keyId], $ip, $now)) {
            throw new AgentBridgeException(401, 'ssh_auth_failed', 'Key not authorized.');
        }

        $keyEntry = $authKeys[$keyId];
        $hostFp = (string) ($ch['host_key_fingerprint'] ?? '');
        $transcript = self::kexTranscript(
            $challengeId,
            $keyId,
            $hostFp,
            (string) $ch['client_nonce'],
            (string) $ch['server_nonce'],
            (string) $ch['client_eph_pub'],
            (string) $ch['server_eph_pub']
        );
        if (!AgentBridgeSshKeys::verify($keyEntry, $transcript, $signature)) {
            throw new AgentBridgeException(401, 'invalid_ssh_signature', 'SSH+ v2 handshake signature verification failed.');
        }

        $shared = base64_decode((string) ($ch['shared_b64'] ?? ''), true);
        if ($shared === false || $shared === '') {
            throw new AgentBridgeException(500, 'invalid_challenge_state', 'Stored challenge state is corrupt.');
        }
        $keys = self::deriveSessionKeys($shared, $transcript);
        $effectiveScopes = $this->computeEffectiveScopes($keyEntry, $serverPermissions);
        $ttl = $env->getInt('AGENT_HUB_SESSION_TTL', 900, 60, 3600);
        $sessionId = 'ss_' . bin2hex(random_bytes(24));

        $jail = '';
        if (!empty($keyEntry['options']['jail'])) {
            $jail = AgentBridgeUtil::normalizeRelPath((string) $keyEntry['options']['jail']);
        }

        $session = [
            'session_id' => $sessionId,
            'key_fingerprint' => $keyId,
            'host_key_fingerprint' => $hostFp,
            'key_comment' => (string) ($keyEntry['comment'] ?? ''),
            'ip' => $ip,
            'scopes' => $effectiveScopes,
            'jail' => $jail,
            'c2s_key' => base64_encode($keys['c2s_key']),
            's2c_key' => base64_encode($keys['s2c_key']),
            'last_seq' => 0,
            'created_at' => $now,
            'expires_at' => $now + $ttl,
        ];

        AgentBridgeUtil::ensureDir($this->sessionsDir);
        AgentBridgeUtil::atomicWrite($this->sessionsDir . '/' . hash('sha256', $sessionId) . '.json', AgentBridgeUtil::jsonEncode($session));
        if (random_int(1, 50) === 1) {
            $this->pruneDir($this->sessionsDir, $now);
        }

        return [
            'protocol' => 'ssh_plus_v2',
            'session_id' => $sessionId,
            'expires_in' => $ttl,
            'expires_at' => $now + $ttl,
            'scopes' => $effectiveScopes,
            'jail' => $jail,
            'key_fingerprint' => $keyId,
            'host_key_fingerprint' => $hostFp,
            'server_proof' => base64_encode(hash_hmac('sha256', $sessionId, $keys['proof_key'], true)),
        ];
    }

    /** @return array<string, mixed> */
    public function unwrapPacket(array $envelope, array $authKeys, AgentBridgeEnv $env, string $ip, int $now): array
    {
        $sessionId = trim((string) ($envelope['session_id'] ?? ''));
        $seq = isset($envelope['seq']) && is_int($envelope['seq']) ? $envelope['seq'] : (ctype_digit((string) ($envelope['seq'] ?? '')) ? (int) $envelope['seq'] : 0);
        $comp = strtolower(trim((string) ($envelope['comp'] ?? 'none')));
        $ivB64 = (string) ($envelope['iv'] ?? '');
        $tagB64 = (string) ($envelope['tag'] ?? '');
        $ctB64 = (string) ($envelope['ciphertext'] ?? '');
        $sigB64 = (string) ($envelope['signature'] ?? '');

        if (!preg_match('/^ss_[a-f0-9]{48}$/', $sessionId) || $seq < 1 || $sigB64 === '') {
            throw new AgentBridgeException(400, 'invalid_ssh_envelope', 'Malformed SSH+ v2 packet envelope.');
        }

        $sessFile = $this->sessionsDir . '/' . hash('sha256', $sessionId) . '.json';
        if (!is_file($sessFile)) {
            throw new AgentBridgeException(401, 'session_not_found', 'SSH+ v2 session not found or expired.');
        }

        $fp = @fopen($sessFile, 'c+b');
        if ($fp === false) {
            throw new AgentBridgeException(500, 'session_open_failed', 'Unable to open session state.');
        }
        flock($fp, LOCK_EX);
        try {
            $session = json_decode((string) stream_get_contents($fp), true);
            if (!is_array($session)) {
                throw new AgentBridgeException(401, 'session_not_found', 'SSH+ v2 session corrupted.');
            }
            if ($now > (int) ($session['expires_at'] ?? 0)) {
                flock($fp, LOCK_UN);
                fclose($fp);
                @unlink($sessFile);
                throw new AgentBridgeException(401, 'session_expired', 'SSH+ v2 session has expired.');
            }
            if ($env->getBool('AGENT_HUB_SESSION_BIND_IP', true) && $ip !== (string) ($session['ip'] ?? '')) {
                throw new AgentBridgeException(401, 'session_ip_mismatch', 'Session IP mismatch.');
            }

            $fingerprint = (string) ($session['key_fingerprint'] ?? '');
            if (!isset($authKeys[$fingerprint]) || !self::validateKeyPolicy($authKeys[$fingerprint], $ip, $now)) {
                flock($fp, LOCK_UN);
                fclose($fp);
                @unlink($sessFile);
                throw new AgentBridgeException(401, 'key_revoked', 'Authorizing key has been revoked or expired.');
            }
            $keyEntry = $authKeys[$fingerprint];

            $expectedSeq = ((int) ($session['last_seq'] ?? 0)) + 1;
            if ($seq !== $expectedSeq) {
                throw new AgentBridgeException(409, 'seq_mismatch', 'Packet sequence mismatch.', [
                    'expected_seq' => $expectedSeq,
                    'received_seq' => $seq,
                ]);
            }

            $ctRaw = base64_decode($ctB64, true);
            if ($ctRaw === false) {
                throw new AgentBridgeException(400, 'invalid_ciphertext', 'Invalid base64 ciphertext.');
            }
            $pktTranscript = self::packetSignatureTranscript($sessionId, $seq, $comp, $ivB64, $tagB64, $ctRaw);
            if (!AgentBridgeSshKeys::verify($keyEntry, $pktTranscript, $sigB64)) {
                throw new AgentBridgeException(401, 'invalid_packet_signature', 'Per-packet asymmetric signature verification failed.');
            }

            $c2sKey = base64_decode((string) ($session['c2s_key'] ?? ''), true);
            $s2cKey = base64_decode((string) ($session['s2c_key'] ?? ''), true);
            if ($c2sKey === false || strlen($c2sKey) !== 32 || $s2cKey === false || strlen($s2cKey) !== 32) {
                throw new AgentBridgeException(500, 'invalid_session_keys', 'Session keys corrupt.');
            }

            $aad = "AGENTBRIDGE-REQ-V2\n{$sessionId}\n{$seq}\n{$comp}";
            $decrypted = self::aesGcmDecrypt($c2sKey, $ivB64, $tagB64, $ctB64, $aad);
            $jsonStr = AgentBridgeUtil::maybeDecompress($decrypted, $comp);
            $payload = json_decode($jsonStr, true);
            if (!is_array($payload)) {
                throw new AgentBridgeException(400, 'invalid_json', 'Decrypted payload must be valid JSON.');
            }

            $session['last_seq'] = $seq;
            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, AgentBridgeUtil::jsonEncode($session));
            fflush($fp);
            flock($fp, LOCK_UN);
            fclose($fp);

            return [
                'session_id' => $sessionId,
                'seq' => $seq,
                'c2s_key' => $c2sKey,
                's2c_key' => $s2cKey,
                'key_entry' => $keyEntry,
                'scopes' => isset($session['scopes']) && is_array($session['scopes']) ? array_values(array_map('strval', $session['scopes'])) : [],
                'jail' => (string) ($session['jail'] ?? ''),
                'host_key_fingerprint' => (string) ($session['host_key_fingerprint'] ?? ''),
                'payload' => $payload,
            ];
        } catch (Throwable $e) {
            if (is_resource($fp)) {
                @flock($fp, LOCK_UN);
                @fclose($fp);
            }
            throw $e;
        }
    }

    public function rekeySession(string $sessionId, int $seq, string $c2sKey, string $s2cKey, string $clientNonceB64): array
    {
        $decoded = base64_decode($clientNonceB64, true);
        if ($decoded === false || strlen($decoded) < 16 || strlen($decoded) > 64) {
            throw new AgentBridgeException(400, 'invalid_client_nonce', 'client_nonce must encode 16-64 random bytes.');
        }
        $serverNonceB64 = base64_encode(random_bytes(32));
        $newKeys = self::deriveRekeyKeys($c2sKey, $s2cKey, $sessionId, $seq, $clientNonceB64, $serverNonceB64);

        $sessFile = $this->sessionsDir . '/' . hash('sha256', $sessionId) . '.json';
        $fp = @fopen($sessFile, 'c+b');
        if ($fp === false) {
            throw new AgentBridgeException(500, 'rekey_failed', 'Unable to open session file for rekey.');
        }
        flock($fp, LOCK_EX);
        $session = json_decode((string) stream_get_contents($fp), true);
        if (is_array($session)) {
            $session['c2s_key'] = base64_encode($newKeys['c2s_key']);
            $session['s2c_key'] = base64_encode($newKeys['s2c_key']);
            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, AgentBridgeUtil::jsonEncode($session));
            fflush($fp);
        }
        flock($fp, LOCK_UN);
        fclose($fp);

        // Current response uses the OLD s2c_key; next packet uses new keys
        return [
            'rekeyed' => true,
            'effective_after_seq' => $seq,
            'server_nonce' => $serverNonceB64,
        ];
    }

    public function closeSession(string $sessionId): void
    {
        if (preg_match('/^ss_[a-f0-9]{48}$/', $sessionId)) {
            @unlink($this->sessionsDir . '/' . hash('sha256', $sessionId) . '.json');
        }
    }

    public static function wrapResponse(string $sessionId, int $seq, string $s2cKey, int $status, array $body): array
    {
        $packed = AgentBridgeUtil::maybeCompress(AgentBridgeUtil::jsonEncode($body));
        $comp = $packed['comp'];
        $aad = "AGENTBRIDGE-RES-V2\n{$sessionId}\n{$seq}\n{$status}\n{$comp}";
        $enc = self::aesGcmEncrypt($s2cKey, $packed['payload'], $aad);
        return [
            'ssh_plus' => 'v2',
            'session_id' => $sessionId,
            'seq' => $seq,
            'status' => $status,
            'comp' => $comp,
            'iv' => $enc['iv'],
            'tag' => $enc['tag'],
            'ciphertext' => $enc['ciphertext'],
        ];
    }

    /** @return list<string> */
    private function computeEffectiveScopes(array $keyEntry, array $serverPermissions): array
    {
        $opts = isset($keyEntry['options']) && is_array($keyEntry['options']) ? $keyEntry['options'] : [];
        if (empty($opts['scopes'])) {
            return $serverPermissions;
        }
        $requested = array_map('strtolower', array_filter(array_map('trim', explode(',', (string) $opts['scopes']))));
        return array_values(array_intersect($serverPermissions, $requested));
    }

    private function pruneDir(string $dir, int $now): void
    {
        $files = @glob($dir . '/*.json');
        if (!is_array($files)) {
            return;
        }
        foreach ($files as $f) {
            $d = json_decode((string) @file_get_contents($f), true);
            if (!is_array($d) || $now > (int) ($d['expires_at'] ?? 0)) {
                @unlink($f);
            }
        }
    }
}

/**
 * Pure-PHP ZIP Archive Engine (with automatic ZipArchive acceleration when available).
 * Supports STORE (0) and DEFLATE (8) with strict Zip-Slip & decompression-bomb defense.
 */
final class AgentBridgeZip
{
    public const MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024;

    private static function crc32u(string $data): int
    {
        return (int) hexdec(hash('crc32b', $data));
    }

    /** @return list<array<string, mixed>> */
    public static function listEntries(string $zipAbs): array
    {
        if (!is_file($zipAbs)) {
            throw new AgentBridgeException(404, 'zip_not_found', 'ZIP archive not found.');
        }
        if (class_exists('ZipArchive')) {
            $za = new ZipArchive();
            if ($za->open($zipAbs) !== true) {
                throw new AgentBridgeException(400, 'invalid_zip', 'Failed to open ZIP archive.');
            }
            $entries = [];
            for ($i = 0; $i < $za->numFiles; $i++) {
                $st = $za->statIndex($i);
                if (is_array($st)) {
                    $name = str_replace('\\', '/', (string) $st['name']);
                    $entries[] = [
                        'name' => $name,
                        'is_dir' => str_ends_with($name, '/'),
                        'size' => (int) ($st['size'] ?? 0),
                        'compressed_size' => (int) ($st['comp_size'] ?? 0),
                        'method' => (int) ($st['comp_method'] ?? 0),
                    ];
                }
            }
            $za->close();
            return $entries;
        }

        $raw = (string) @file_get_contents($zipAbs);
        return array_map(static fn(array $e): array => [
            'name' => $e['name'],
            'is_dir' => $e['is_dir'],
            'size' => $e['size'],
            'compressed_size' => $e['compressed_size'],
            'method' => $e['method'],
        ], self::parseCentralDirectory($raw));
    }

    /**
     * @param list<array{abs: string, rel: string}> $sources
     */
    public static function create(string $zipAbs, array $sources): array
    {
        AgentBridgeUtil::ensureDir(dirname($zipAbs));
        $fileCount = 0;
        $totalBytes = 0;

        if (class_exists('ZipArchive')) {
            $za = new ZipArchive();
            if ($za->open($zipAbs, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
                throw new AgentBridgeException(500, 'zip_create_failed', 'Failed to create ZIP archive.');
            }
            foreach ($sources as $src) {
                $abs = $src['abs'];
                $rel = ltrim(str_replace('\\', '/', $src['rel']), '/');
                if (is_dir($abs)) {
                    $za->addEmptyDir(rtrim($rel, '/') . '/');
                    $it = new RecursiveIteratorIterator(
                        new RecursiveDirectoryIterator($abs, FilesystemIterator::SKIP_DOTS),
                        RecursiveIteratorIterator::SELF_FIRST
                    );
                    foreach ($it as $item) {
                        if ($item->isLink()) {
                            continue;
                        }
                        $subRel = ltrim(str_replace('\\', '/', substr($item->getPathname(), strlen($abs))), '/');
                        $entryName = rtrim($rel, '/') . '/' . $subRel;
                        if ($item->isDir()) {
                            $za->addEmptyDir($entryName . '/');
                        } else {
                            $za->addFile($item->getPathname(), $entryName);
                            $fileCount++;
                            $totalBytes += (int) $item->getSize();
                        }
                    }
                } elseif (is_file($abs)) {
                    $za->addFile($abs, $rel);
                    $fileCount++;
                    $totalBytes += (int) (@filesize($abs) ?: 0);
                }
            }
            $za->close();
            return [
                'engine' => 'ZipArchive',
                'files' => $fileCount,
                'source_bytes' => $totalBytes,
                'zip_bytes' => (int) (@filesize($zipAbs) ?: 0),
            ];
        }

        // Pure-PHP ZIP writer
        $localParts = [];
        $centralParts = [];
        $offset = 0;

        $addEntry = static function (string $name, string $data, bool $isDir, int $mtime) use (&$localParts, &$centralParts, &$offset, &$fileCount, &$totalBytes): void {
            $name = ltrim(str_replace('\\', '/', $name), '/');
            if ($isDir && !str_ends_with($name, '/')) {
                $name .= '/';
            }
            $crc = $isDir ? 0 : self::crc32u($data);
            $method = 0;
            $payload = $data;
            if (!$isDir && strlen($data) > 0 && function_exists('gzdeflate')) {
                $def = @gzdeflate($data, 6);
                if (is_string($def) && strlen($def) < strlen($data)) {
                    $method = 8;
                    $payload = $def;
                }
            }
            $dt = getdate($mtime > 0 ? $mtime : time());
            $dosDate = ((max(1980, $dt['year']) - 1980) << 9) | ($dt['mon'] << 5) | $dt['mday'];
            $dosTime = ($dt['hours'] << 11) | ($dt['minutes'] << 5) | intdiv($dt['seconds'], 2);
            $flags = 0x0800; // UTF-8

            $lfh = pack('VvvvvvVVVvv', 0x04034b50, 20, $flags, $method, $dosTime, $dosDate, $crc, strlen($payload), strlen($data), strlen($name), 0);
            $localParts[] = $lfh . $name . $payload;

            $cdh = pack('VvvvvvvVVVvvvvvVV', 0x02014b50, 20, 20, $flags, $method, $dosTime, $dosDate, $crc, strlen($payload), strlen($data), strlen($name), 0, 0, 0, 0, $isDir ? 0x10 : 0x20, $offset);
            $centralParts[] = $cdh . $name;
            $offset += strlen($lfh) + strlen($name) + strlen($payload);
            if (!$isDir) {
                $fileCount++;
                $totalBytes += strlen($data);
            }
        };

        foreach ($sources as $src) {
            $abs = $src['abs'];
            $rel = ltrim(str_replace('\\', '/', $src['rel']), '/');
            if (is_dir($abs)) {
                $addEntry($rel . '/', '', true, (int) (@filemtime($abs) ?: time()));
                $it = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator($abs, FilesystemIterator::SKIP_DOTS),
                    RecursiveIteratorIterator::SELF_FIRST
                );
                foreach ($it as $item) {
                    if ($item->isLink()) {
                        continue;
                    }
                    $subRel = ltrim(str_replace('\\', '/', substr($item->getPathname(), strlen($abs))), '/');
                    $entryName = rtrim($rel, '/') . '/' . $subRel;
                    if ($item->isDir()) {
                        $addEntry($entryName . '/', '', true, $item->getMTime());
                    } else {
                        $bytes = (string) @file_get_contents($item->getPathname());
                        $addEntry($entryName, $bytes, false, $item->getMTime());
                    }
                }
            } elseif (is_file($abs)) {
                $addEntry($rel, (string) @file_get_contents($abs), false, (int) (@filemtime($abs) ?: time()));
            }
        }

        $cd = implode('', $centralParts);
        $count = count($centralParts);
        $eocd = pack('VvvvvVVv', 0x06054b50, 0, 0, $count, $count, strlen($cd), $offset, 0);
        AgentBridgeUtil::atomicWrite($zipAbs, implode('', $localParts) . $cd . $eocd);

        return [
            'engine' => 'pure-php',
            'files' => $fileCount,
            'source_bytes' => $totalBytes,
            'zip_bytes' => (int) (@filesize($zipAbs) ?: 0),
        ];
    }

    public static function extract(string $zipAbs, string $destRel, AgentBridgeFs $fs, bool $validatePhp = true): array
    {
        if (!is_file($zipAbs)) {
            throw new AgentBridgeException(404, 'zip_not_found', 'ZIP archive not found.');
        }
        $destResolved = $fs->resolvePath($destRel, true);
        $raw = (string) @file_get_contents($zipAbs);
        $entries = self::parseCentralDirectory($raw);

        // Phase 1: Validate every entry before writing anything (Zip-Slip, bombs, secrets, self-protect)
        $totalOut = 0;
        $toExtract = [];
        foreach ($entries as $entry) {
            $name = str_replace('\\', '/', $entry['name']);
            if (str_contains($name, "\0") || str_starts_with($name, '/') || preg_match('#^[A-Za-z]:/#', $name) === 1) {
                throw new AgentBridgeException(403, 'zip_slip_denied', 'Illegal absolute path in ZIP entry: ' . $name);
            }
            $cleanRel = AgentBridgeUtil::normalizeRelPath($name);
            if ($cleanRel === '') {
                continue;
            }
            $targetRel = $destResolved['rel'] === '' ? $cleanRel : ($destResolved['rel'] . '/' . $cleanRel);
            $resolvedTarget = $fs->resolvePath($targetRel, true);
            $totalOut += (int) $entry['size'];
            if ($totalOut > self::MAX_UNCOMPRESSED_BYTES) {
                throw new AgentBridgeException(413, 'zip_bomb_denied', 'ZIP uncompressed size exceeds 100 MB safety limit.');
            }
            $toExtract[] = ['entry' => $entry, 'target' => $resolvedTarget];
        }

        // Phase 2: Extract safely
        $extractedFiles = 0;
        $extractedDirs = 0;
        foreach ($toExtract as $item) {
            $entry = $item['entry'];
            $target = $item['target'];
            if ($entry['is_dir']) {
                AgentBridgeUtil::ensureDir($target['abs']);
                $extractedDirs++;
                continue;
            }
            $data = self::extractEntryData($raw, $entry);
            if ($validatePhp && str_ends_with(strtolower($target['rel']), '.php')) {
                AgentBridgeUtil::validatePhpSyntax($data);
            }
            AgentBridgeUtil::ensureDir(dirname($target['abs']));
            AgentBridgeUtil::atomicWrite($target['abs'], $data);
            AgentBridgeUtil::invalidateOpcache($target['abs']);
            $extractedFiles++;
        }

        return [
            'engine' => class_exists('ZipArchive') ? 'hybrid-safe' : 'pure-php',
            'destination' => $destResolved['rel'],
            'extracted_files' => $extractedFiles,
            'extracted_dirs' => $extractedDirs,
            'total_bytes' => $totalOut,
        ];
    }

    /** @return list<array<string, mixed>> */
    private static function parseCentralDirectory(string $raw): array
    {
        $len = strlen($raw);
        $eocdOffset = -1;
        $minOffset = max(0, $len - 65557);
        for ($i = $len - 22; $i >= $minOffset; $i--) {
            if (substr($raw, $i, 4) === "PK\x05\x06") {
                $eocdOffset = $i;
                break;
            }
        }
        if ($eocdOffset < 0) {
            throw new AgentBridgeException(400, 'invalid_zip', 'Invalid ZIP archive: EOCD not found.');
        }
        $eocd = unpack('Vsig/vdisk/vdiskStart/vdiskEntries/vtotalEntries/VcdSize/VcdOffset/vcommentLen', substr($raw, $eocdOffset, 22));
        $total = (int) ($eocd['totalEntries'] ?? 0);
        $ptr = (int) ($eocd['cdOffset'] ?? 0);
        $entries = [];

        for ($i = 0; $i < $total; $i++) {
            if ($ptr + 46 > $len || substr($raw, $ptr, 4) !== "PK\x01\x02") {
                throw new AgentBridgeException(400, 'invalid_zip', 'Corrupt ZIP central directory.');
            }
            $h = unpack('Vsig/vverMade/vverNeed/vflags/vmethod/vtime/vdate/Vcrc/VcompSize/VuncompSize/vnameLen/vextraLen/vcommentLen/vdisk/vintAttr/VextAttr/VlocalOffset', substr($raw, $ptr, 46));
            $name = substr($raw, $ptr + 46, (int) $h['nameLen']);
            $entries[] = [
                'name' => $name,
                'is_dir' => str_ends_with(str_replace('\\', '/', $name), '/'),
                'method' => (int) $h['method'],
                'crc' => (int) $h['crc'],
                'compressed_size' => (int) $h['compSize'],
                'size' => (int) $h['uncompSize'],
                'local_offset' => (int) $h['localOffset'],
            ];
            $ptr += 46 + (int) $h['nameLen'] + (int) $h['extraLen'] + (int) $h['commentLen'];
        }
        return $entries;
    }

    private static function extractEntryData(string $raw, array $entry): string
    {
        $off = (int) $entry['local_offset'];
        if ($off + 30 > strlen($raw) || substr($raw, $off, 4) !== "PK\x03\x04") {
            throw new AgentBridgeException(400, 'invalid_zip', 'Invalid local file header for: ' . $entry['name']);
        }
        $lh = unpack('vnameLen/vextraLen', substr($raw, $off + 26, 4));
        $start = $off + 30 + (int) $lh['nameLen'] + (int) $lh['extraLen'];
        $compData = substr($raw, $start, (int) $entry['compressed_size']);
        $method = (int) $entry['method'];
        if ($method === 0) {
            return $compData;
        }
        if ($method === 8) {
            if (!function_exists('gzinflate')) {
                throw new AgentBridgeException(500, 'zlib_missing', 'zlib is required to extract DEFLATE entries.');
            }
            $data = @gzinflate($compData, self::MAX_UNCOMPRESSED_BYTES);
            if ($data === false) {
                throw new AgentBridgeException(400, 'invalid_zip', 'Failed to inflate ZIP entry: ' . $entry['name']);
            }
            return $data;
        }
        throw new AgentBridgeException(400, 'unsupported_zip_method', 'Unsupported compression method ' . $method . ' in ' . $entry['name']);
    }
}

final class AgentBridgeFs
{
    /** @var list<string> */
    public const DEFAULT_EXCLUDES = [
        '.git',
        'vendor',
        'node_modules',
        '_vault',
        '.agent-bridge',
        'storage/sessions',
        'uploads',
    ];

    private string $projectRootReal;
    private string $rootReal;
    private string $bridgeReal;
    private string $vaultReal;
    private string $backupDir;
    private string $uploadDir;
    private string $releaseDir;
    private int $maxReadBytes;
    private bool $allowSelfUpdate;

    public function __construct(string $projectRoot, string $bridgeDir, string $vaultDir, string $runtimeDir, AgentBridgeEnv $env)
    {
        $real = realpath($projectRoot);
        if ($real === false) {
            throw new AgentBridgeException(500, 'invalid_root', 'Project root does not exist.');
        }
        $this->projectRootReal = rtrim(str_replace('\\', '/', $real), '/');
        $this->rootReal = $this->projectRootReal;
        $this->bridgeReal = rtrim(str_replace('\\', '/', (string) (realpath($bridgeDir) ?: $bridgeDir)), '/');
        $this->vaultReal = rtrim(str_replace('\\', '/', (string) (realpath($vaultDir) ?: $vaultDir)), '/');
        $rt = rtrim(str_replace('\\', '/', $runtimeDir), '/');
        $this->backupDir = $rt . '/backups';
        $this->uploadDir = $rt . '/uploads';
        $this->releaseDir = $rt . '/releases';
        $this->maxReadBytes = $env->getInt('AGENT_HUB_MAX_READ_BYTES', 2 * 1024 * 1024, 4096, 10 * 1024 * 1024);
        $this->allowSelfUpdate = $env->getBool('AGENT_HUB_ALLOW_SELF_UPDATE', false);
    }

    public function setJail(string $relSubdir): void
    {
        $clean = AgentBridgeUtil::normalizeRelPath($relSubdir);
        if ($clean === '') {
            $this->rootReal = $this->projectRootReal;
            return;
        }
        $cand = $this->projectRootReal . '/' . $clean;
        $real = realpath($cand);
        if ($real === false || !is_dir($real)) {
            throw new AgentBridgeException(403, 'jail_invalid', 'Configured key jail directory does not exist.');
        }
        $norm = rtrim(str_replace('\\', '/', $real), '/');
        if (!$this->isInsideDir($norm, $this->projectRootReal)) {
            throw new AgentBridgeException(403, 'jail_escape', 'Configured key jail escapes project root.');
        }
        $this->rootReal = $norm;
    }

    public function rootReal(): string
    {
        return $this->rootReal;
    }

    public function projectRootReal(): string
    {
        return $this->projectRootReal;
    }

    private function isInsideDir(string $absNorm, string $baseNorm): bool
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            $a = strtolower($absNorm);
            $b = strtolower($baseNorm);
            return $a === $b || str_starts_with($a, $b . '/');
        }
        return $absNorm === $baseNorm || str_starts_with($absNorm, $baseNorm . '/');
    }

    public function isSecretPath(string $relPath, string $absPath = ''): bool
    {
        if ($absPath !== '' && $this->isInsideDir($absPath, $this->vaultReal)) {
            return true;
        }
        $norm = strtolower(ltrim(str_replace('\\', '/', $relPath), '/'));
        if ($norm === '') {
            return false;
        }
        $base = basename($norm);
        if ($base === '.env' || str_starts_with($base, '.env.') || str_ends_with($base, '.env') || $base === '.hub.env') {
            return true;
        }
        if (str_contains($base, 'token') && str_ends_with($base, '.json')) {
            return true;
        }
        foreach (['.pem', '.key', '.pfx', '.p12'] as $ext) {
            if (str_ends_with($base, $ext)) {
                return true;
            }
        }
        if (str_starts_with($base, 'sess_') || $base === 'host_key.json' || str_contains($base, 'authorized_keys')) {
            return true;
        }
        if (
            $norm === '_vault' || str_starts_with($norm, '_vault/')
            || str_contains($norm, '/_vault/') || str_ends_with($norm, '/_vault')
            || $norm === '.agent-bridge' || str_starts_with($norm, '.agent-bridge/')
            || $norm === 'storage/agent-hub' || str_starts_with($norm, 'storage/agent-hub/')
            || $norm === 'storage/sessions' || str_starts_with($norm, 'storage/sessions/')
        ) {
            return true;
        }
        return false;
    }

    public function isSelfProtectedPath(string $absNorm): bool
    {
        return $this->isInsideDir($absNorm, $this->bridgeReal);
    }

    /** @return array{rel: string, abs: string} */
    public function resolvePath(string $inputPath, bool $forWrite = false): array
    {
        $rel = AgentBridgeUtil::normalizeRelPath($inputPath);
        $candidate = $rel === '' ? $this->rootReal : ($this->rootReal . '/' . $rel);

        if (file_exists($candidate) || is_link($candidate)) {
            $real = realpath($candidate);
            if ($real === false) {
                throw new AgentBridgeException(403, 'symlink_denied', 'Broken or inaccessible symlink rejected.');
            }
            $realNorm = rtrim(str_replace('\\', '/', $real), '/');
            if (!$this->isInsideDir($realNorm, $this->rootReal)) {
                throw new AgentBridgeException(403, 'path_escape_denied', 'Resolved path escapes jail root.');
            }
            $actualRel = ltrim(substr($realNorm, strlen($this->rootReal)), '/');
            if ($this->isSecretPath($actualRel, $realNorm)) {
                throw new AgentBridgeException(403, 'secret_path_denied', 'Access to sensitive path is denied.');
            }
            if ($forWrite && !$this->allowSelfUpdate && $this->isSelfProtectedPath($realNorm)) {
                throw new AgentBridgeException(403, 'self_protection_denied', 'Modifying AgentBridge files is disabled.');
            }
            return ['rel' => $actualRel, 'abs' => $realNorm];
        }

        // Walk up to nearest existing ancestor
        $probe = $candidate;
        $suffix = [];
        while (!file_exists($probe) && !is_link($probe)) {
            $parent = dirname($probe);
            if ($parent === $probe) {
                throw new AgentBridgeException(403, 'path_escape_denied', 'Unable to verify target directory.');
            }
            array_unshift($suffix, basename($probe));
            $probe = $parent;
        }
        $ancestorReal = realpath($probe);
        if ($ancestorReal === false) {
            throw new AgentBridgeException(403, 'path_escape_denied', 'Parent path cannot be resolved.');
        }
        $ancestorNorm = rtrim(str_replace('\\', '/', $ancestorReal), '/');
        if (!$this->isInsideDir($ancestorNorm, $this->rootReal)) {
            throw new AgentBridgeException(403, 'path_escape_denied', 'Parent path escapes jail root.');
        }
        $combined = $suffix === [] ? $ancestorNorm : ($ancestorNorm . '/' . implode('/', $suffix));
        $actualRel = ltrim(substr($combined, strlen($this->rootReal)), '/');
        if ($this->isSecretPath($actualRel, $combined)) {
            throw new AgentBridgeException(403, 'secret_path_denied', 'Target resolves to a sensitive path.');
        }
        if ($forWrite && !$this->allowSelfUpdate && $this->isSelfProtectedPath($combined)) {
            throw new AgentBridgeException(403, 'self_protection_denied', 'Target resolves to AgentBridge files.');
        }
        return ['rel' => $actualRel, 'abs' => $combined];
    }

    private function isExcluded(string $relPath, array $excludes): bool
    {
        $norm = strtolower(ltrim(str_replace('\\', '/', $relPath), '/'));
        if ($norm === '') {
            return false;
        }
        $base = basename($norm);
        foreach ($excludes as $ex) {
            $exNorm = strtolower(trim(str_replace('\\', '/', (string) $ex), '/'));
            if ($exNorm === '') {
                continue;
            }
            if (str_contains($exNorm, '/')) {
                if ($norm === $exNorm || str_starts_with($norm, $exNorm . '/')) {
                    return true;
                }
            } else {
                if ($base === $exNorm || $norm === $exNorm || str_starts_with($norm, $exNorm . '/')) {
                    return true;
                }
            }
        }
        return false;
    }

    private function extensionMatches(string $relPath, array $extensions): bool
    {
        if ($extensions === [] || in_array('*', $extensions, true)) {
            return true;
        }
        $base = strtolower(basename($relPath));
        $ext = strtolower(pathinfo($base, PATHINFO_EXTENSION));
        foreach ($extensions as $allowed) {
            $a = ltrim(strtolower(trim((string) $allowed)), '.');
            if ($a === '' || ($a === 'htaccess' && $base === '.htaccess') || $ext === $a) {
                return true;
            }
        }
        return false;
    }

    public function listDir(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''));
        if (!is_dir($resolved['abs'])) {
            throw new AgentBridgeException(404, 'directory_not_found', 'Directory not found.');
        }
        $items = @scandir($resolved['abs']);
        if (!is_array($items)) {
            throw new AgentBridgeException(500, 'read_dir_failed', 'Unable to list directory.');
        }
        $entries = [];
        foreach ($items as $name) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $childRel = $resolved['rel'] === '' ? $name : ($resolved['rel'] . '/' . $name);
            $childAbs = $resolved['abs'] . '/' . $name;
            if ($this->isSecretPath($childRel, $childAbs)) {
                continue;
            }
            $type = is_link($childAbs) ? 'symlink' : (is_dir($childAbs) ? 'dir' : 'file');
            $stat = @stat($childAbs);
            $perms = is_array($stat) ? substr(sprintf('%o', $stat['mode']), -4) : null;
            $entries[] = [
                'name' => $name,
                'path' => $childRel,
                'type' => $type,
                'size' => ($type === 'file' && is_array($stat)) ? (int) $stat['size'] : 0,
                'perms' => $perms,
                'mtime' => is_array($stat) ? gmdate('c', (int) $stat['mtime']) : null,
            ];
        }
        usort($entries, static fn(array $a, array $b): int => $a['type'] !== $b['type'] ? ($a['type'] === 'dir' ? -1 : 1) : strcasecmp($a['name'], $b['name']));
        return ['path' => $resolved['rel'], 'count' => count($entries), 'entries' => $entries];
    }

    public function tree(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''));
        if (!is_dir($resolved['abs'])) {
            throw new AgentBridgeException(404, 'directory_not_found', 'Directory not found.');
        }
        $maxDepth = max(1, min(12, (int) ($params['max_depth'] ?? 4)));
        $maxEntries = max(1, min(5000, (int) ($params['max_entries'] ?? 2000)));
        $excludes = isset($params['exclude']) && is_array($params['exclude']) ? $params['exclude'] : self::DEFAULT_EXCLUDES;

        $entries = [];
        $truncated = false;
        $walk = function (string $absDir, string $relDir, int $depth) use (&$walk, &$entries, &$truncated, $maxDepth, $maxEntries, $excludes): void {
            if ($depth > $maxDepth || $truncated) {
                return;
            }
            $items = @scandir($absDir);
            if (!is_array($items)) {
                return;
            }
            foreach ($items as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                if (count($entries) >= $maxEntries) {
                    $truncated = true;
                    return;
                }
                $childRel = $relDir === '' ? $name : ($relDir . '/' . $name);
                $childAbs = $absDir . '/' . $name;
                if ($this->isSecretPath($childRel, $childAbs) || $this->isExcluded($childRel, $excludes)) {
                    continue;
                }
                if (is_link($childAbs)) {
                    continue;
                }
                $isDir = is_dir($childAbs);
                $entries[] = [
                    'path' => $childRel,
                    'type' => $isDir ? 'dir' : 'file',
                    'size' => $isDir ? 0 : (int) (@filesize($childAbs) ?: 0),
                    'mtime' => ($m = @filemtime($childAbs)) !== false ? gmdate('c', $m) : null,
                ];
                if ($isDir) {
                    $walk($childAbs, $childRel, $depth + 1);
                }
            }
        };
        $walk($resolved['abs'], $resolved['rel'], 1);
        return ['path' => $resolved['rel'], 'max_depth' => $maxDepth, 'count' => count($entries), 'truncated' => $truncated, 'entries' => $entries];
    }

    public function stat(array $params): array
    {
        $paths = isset($params['paths']) && is_array($params['paths']) ? $params['paths'] : [($params['path'] ?? '')];
        $results = [];
        foreach ($paths as $rawPath) {
            $resolved = $this->resolvePath((string) $rawPath);
            if (!file_exists($resolved['abs'])) {
                $results[] = ['path' => $resolved['rel'], 'exists' => false];
                continue;
            }
            $st = @stat($resolved['abs']);
            $isDir = is_dir($resolved['abs']);
            $size = $isDir ? 0 : (int) (@filesize($resolved['abs']) ?: 0);
            $results[] = [
                'path' => $resolved['rel'],
                'exists' => true,
                'type' => $isDir ? 'dir' : 'file',
                'size' => $size,
                'perms' => is_array($st) ? substr(sprintf('%o', $st['mode']), -4) : null,
                'mtime' => is_array($st) ? gmdate('c', (int) $st['mtime']) : null,
                'sha256' => (!$isDir && $size <= 50 * 1024 * 1024) ? (@hash_file('sha256', $resolved['abs']) ?: null) : null,
            ];
        }
        return isset($params['paths']) ? ['items' => $results] : $results[0];
    }

    public function manifest(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''));
        if (!is_dir($resolved['abs'])) {
            throw new AgentBridgeException(404, 'directory_not_found', 'Directory not found.');
        }
        $extensions = isset($params['extensions']) && is_array($params['extensions']) ? $params['extensions'] : ['*'];
        $excludes = isset($params['exclude']) && is_array($params['exclude']) ? $params['exclude'] : self::DEFAULT_EXCLUDES;
        $maxFiles = max(1, min(15000, (int) ($params['max_files'] ?? 5000)));
        $includeHash = (bool) ($params['include_sha256'] ?? true);

        $files = [];
        $truncated = false;
        $walk = function (string $absDir, string $relDir) use (&$walk, &$files, &$truncated, $extensions, $excludes, $maxFiles, $includeHash): void {
            if ($truncated) {
                return;
            }
            $items = @scandir($absDir);
            if (!is_array($items)) {
                return;
            }
            foreach ($items as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                if (count($files) >= $maxFiles) {
                    $truncated = true;
                    return;
                }
                $childRel = $relDir === '' ? $name : ($relDir . '/' . $name);
                $childAbs = $absDir . '/' . $name;
                if ($this->isSecretPath($childRel, $childAbs) || $this->isExcluded($childRel, $excludes) || $this->isSelfProtectedPath($childAbs) || is_link($childAbs)) {
                    continue;
                }
                if (is_dir($childAbs)) {
                    $walk($childAbs, $childRel);
                    continue;
                }
                if (!$this->extensionMatches($childRel, $extensions)) {
                    continue;
                }
                $size = (int) (@filesize($childAbs) ?: 0);
                $entry = ['path' => $childRel, 'size' => $size, 'mtime' => (int) (@filemtime($childAbs) ?: 0)];
                if ($includeHash && $size <= 20 * 1024 * 1024) {
                    $entry['sha256'] = (string) (@hash_file('sha256', $childAbs) ?: '');
                }
                $files[$childRel] = $entry;
            }
        };
        $walk($resolved['abs'], $resolved['rel']);
        ksort($files);
        return ['path' => $resolved['rel'], 'count' => count($files), 'truncated' => $truncated, 'files' => $files];
    }

    public function read(array $params): array
    {
        $rawPath = (string) ($params['path'] ?? '');
        if ($rawPath === '') {
            throw new AgentBridgeException(400, 'path_required', 'path is required.');
        }
        $resolved = $this->resolvePath($rawPath);
        if (!is_file($resolved['abs'])) {
            throw new AgentBridgeException(404, 'file_not_found', 'File not found.');
        }
        $encoding = strtolower((string) ($params['encoding'] ?? 'utf-8'));
        $size = (int) (@filesize($resolved['abs']) ?: 0);
        $maxBytes = min($this->maxReadBytes, max(1, (int) ($params['max_bytes'] ?? $this->maxReadBytes)));
        $sha = $size <= 25 * 1024 * 1024 ? (@hash_file('sha256', $resolved['abs']) ?: null) : null;

        if ($encoding === 'base64') {
            $offset = max(0, (int) ($params['byte_offset'] ?? 0));
            $fh = @fopen($resolved['abs'], 'rb');
            if ($fh === false) {
                throw new AgentBridgeException(500, 'read_failed', 'Unable to open file.');
            }
            if ($offset > 0) {
                fseek($fh, $offset);
            }
            $data = (string) fread($fh, $maxBytes);
            $truncated = !feof($fh);
            fclose($fh);
            return ['path' => $resolved['rel'], 'encoding' => 'base64', 'size' => $size, 'sha256' => $sha, 'byte_offset' => $offset, 'bytes_read' => strlen($data), 'truncated' => $truncated, 'content' => base64_encode($data)];
        }

        $startLine = isset($params['start_line']) ? max(1, (int) $params['start_line']) : null;
        $endLine = isset($params['end_line']) ? max(1, (int) $params['end_line']) : null;
        if ($startLine !== null || $endLine !== null) {
            $sLine = $startLine ?? 1;
            $eLine = $endLine ?? ($sLine + 799);
            $fh = @fopen($resolved['abs'], 'rb');
            if ($fh === false) {
                throw new AgentBridgeException(500, 'read_failed', 'Unable to open file.');
            }
            $out = '';
            $lineNo = 0;
            $truncated = false;
            while (($line = fgets($fh)) !== false) {
                $lineNo++;
                if ($lineNo < $sLine) {
                    continue;
                }
                if ($lineNo > $eLine || strlen($out) + strlen($line) > $maxBytes) {
                    $truncated = true;
                    break;
                }
                $out .= $line;
            }
            $totalLines = $lineNo;
            while ($totalLines < 500000 && fgets($fh) !== false) {
                $totalLines++;
            }
            fclose($fh);
            return ['path' => $resolved['rel'], 'encoding' => 'utf-8', 'size' => $size, 'sha256' => $sha, 'start_line' => $sLine, 'end_line' => min($eLine, max($sLine, $lineNo)), 'total_lines' => $totalLines, 'truncated' => $truncated, 'content' => $out];
        }

        $offset = max(0, (int) ($params['byte_offset'] ?? 0));
        $fh = @fopen($resolved['abs'], 'rb');
        if ($fh === false) {
            throw new AgentBridgeException(500, 'read_failed', 'Unable to open file.');
        }
        if ($offset > 0) {
            fseek($fh, $offset);
        }
        $data = (string) fread($fh, $maxBytes);
        $truncated = !feof($fh);
        fclose($fh);
        return ['path' => $resolved['rel'], 'encoding' => 'utf-8', 'size' => $size, 'sha256' => $sha, 'byte_offset' => $offset, 'bytes_read' => strlen($data), 'truncated' => $truncated, 'content' => $data];
    }

    public function search(array $params): array
    {
        $query = (string) ($params['query'] ?? '');
        if ($query === '') {
            throw new AgentBridgeException(400, 'query_required', 'query is required.');
        }
        $isRegex = (bool) ($params['is_regex'] ?? false);
        $caseSensitive = (bool) ($params['case_sensitive'] ?? false);
        $contextLines = max(0, min(5, (int) ($params['context_lines'] ?? 0)));
        $maxMatches = max(1, min(500, (int) ($params['max_matches'] ?? 100)));
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''));
        $extensions = isset($params['extensions']) && is_array($params['extensions']) ? $params['extensions'] : ['*'];
        $excludes = isset($params['exclude']) && is_array($params['exclude']) ? $params['exclude'] : self::DEFAULT_EXCLUDES;

        $pattern = '';
        if ($isRegex) {
            $pattern = '#' . str_replace('#', '\\#', $query) . '#' . ($caseSensitive ? 'u' : 'iu');
            if (@preg_match($pattern, '') === false) {
                throw new AgentBridgeException(400, 'invalid_regex', 'Invalid regular expression.');
            }
        }

        $matches = [];
        $filesScanned = 0;
        $truncated = false;

        $scanFile = function (string $absFile, string $relFile) use (&$matches, &$filesScanned, &$truncated, $query, $isRegex, $pattern, $caseSensitive, $maxMatches, $contextLines): void {
            if ($truncated) {
                return;
            }
            $size = (int) (@filesize($absFile) ?: 0);
            if ($size > 2 * 1024 * 1024) {
                return;
            }
            $content = @file_get_contents($absFile);
            if ($content === false || AgentBridgeUtil::isLikelyBinary(substr($content, 0, 512))) {
                return;
            }
            $filesScanned++;
            $lines = preg_split('/\r\n|\r|\n/', $content) ?: [];
            $total = count($lines);
            for ($i = 0; $i < $total; $i++) {
                $line = $lines[$i];
                $col = null;
                if ($isRegex) {
                    if (@preg_match($pattern, $line, $m, PREG_OFFSET_CAPTURE) === 1) {
                        $col = ((int) $m[0][1]) + 1;
                    }
                } else {
                    $pos = $caseSensitive ? strpos($line, $query) : stripos($line, $query);
                    if ($pos !== false) {
                        $col = $pos + 1;
                    }
                }
                if ($col !== null) {
                    $item = [
                        'path' => $relFile,
                        'line' => $i + 1,
                        'column' => $col,
                        'snippet' => strlen($line) > 300 ? substr($line, max(0, $col - 80), 300) : $line,
                    ];
                    if ($contextLines > 0) {
                        $item['before'] = array_slice($lines, max(0, $i - $contextLines), min($contextLines, $i));
                        $item['after'] = array_slice($lines, $i + 1, $contextLines);
                    }
                    $matches[] = $item;
                    if (count($matches) >= $maxMatches) {
                        $truncated = true;
                        return;
                    }
                }
            }
        };

        if (is_file($resolved['abs'])) {
            $scanFile($resolved['abs'], $resolved['rel']);
        } elseif (is_dir($resolved['abs'])) {
            $walk = function (string $absDir, string $relDir) use (&$walk, &$truncated, $scanFile, $extensions, $excludes): void {
                if ($truncated) {
                    return;
                }
                $items = @scandir($absDir);
                if (!is_array($items)) {
                    return;
                }
                foreach ($items as $name) {
                    if ($name === '.' || $name === '..' || $truncated) {
                        continue;
                    }
                    $childRel = $relDir === '' ? $name : ($relDir . '/' . $name);
                    $childAbs = $absDir . '/' . $name;
                    if ($this->isSecretPath($childRel, $childAbs) || $this->isExcluded($childRel, $excludes) || is_link($childAbs)) {
                        continue;
                    }
                    if (is_dir($childAbs)) {
                        $walk($childAbs, $childRel);
                    } elseif ($this->extensionMatches($childRel, $extensions)) {
                        $scanFile($childAbs, $childRel);
                    }
                }
            };
            $walk($resolved['abs'], $resolved['rel']);
        } else {
            throw new AgentBridgeException(404, 'path_not_found', 'Search path not found.');
        }

        return ['query' => $query, 'is_regex' => $isRegex, 'files_scanned' => $filesScanned, 'match_count' => count($matches), 'truncated' => $truncated, 'matches' => $matches];
    }

    public function write(array $params): array
    {
        $rawPath = (string) ($params['path'] ?? '');
        if ($rawPath === '' || !array_key_exists('content', $params) || !is_string($params['content'])) {
            throw new AgentBridgeException(400, 'invalid_params', 'path and string content are required.');
        }
        $resolved = $this->resolvePath($rawPath, true);
        if ($resolved['rel'] === '') {
            throw new AgentBridgeException(400, 'invalid_path', 'Cannot write to jail root.');
        }
        $encoding = strtolower((string) ($params['encoding'] ?? 'utf-8'));
        $bytes = $encoding === 'base64' ? base64_decode($params['content'], true) : $params['content'];
        if ($bytes === false) {
            throw new AgentBridgeException(400, 'invalid_base64', 'Invalid base64 content.');
        }
        if (is_dir($resolved['abs'])) {
            throw new AgentBridgeException(400, 'is_directory', 'Target path is a directory.');
        }
        $exists = is_file($resolved['abs']);
        if ($exists && !empty($params['expected_sha256'])) {
            $curSha = (string) (@hash_file('sha256', $resolved['abs']) ?: '');
            if (!hash_equals(strtolower((string) $params['expected_sha256']), strtolower($curSha))) {
                throw new AgentBridgeException(409, 'sha256_mismatch', 'File changed on server.', ['expected' => $params['expected_sha256'], 'actual' => $curSha]);
            }
        }
        if ((bool) ($params['validate_php'] ?? true) && str_ends_with(strtolower($resolved['rel']), '.php')) {
            AgentBridgeUtil::validatePhpSyntax($bytes);
        }
        $parent = dirname($resolved['abs']);
        if (!is_dir($parent)) {
            if (!($params['create_dirs'] ?? true)) {
                throw new AgentBridgeException(404, 'parent_missing', 'Parent directory does not exist.');
            }
            AgentBridgeUtil::ensureDir($parent);
        }
        $backupId = ($exists && (bool) ($params['backup'] ?? true)) ? $this->createBackup($resolved['rel'], $resolved['abs'], 'write') : null;
        AgentBridgeUtil::atomicWrite($resolved['abs'], $bytes);
        AgentBridgeUtil::invalidateOpcache($resolved['abs']);
        return ['path' => $resolved['rel'], 'created' => !$exists, 'size' => strlen($bytes), 'sha256' => hash('sha256', $bytes), 'backup_id' => $backupId];
    }

    public function preparePatch(array $params): array
    {
        $rawPath = (string) ($params['path'] ?? '');
        if ($rawPath === '' || empty($params['edits']) || !is_array($params['edits'])) {
            throw new AgentBridgeException(400, 'invalid_params', 'path and non-empty edits array are required.');
        }
        $resolved = $this->resolvePath($rawPath, true);
        if (!is_file($resolved['abs'])) {
            throw new AgentBridgeException(404, 'file_not_found', 'File not found.');
        }
        $original = (string) @file_get_contents($resolved['abs']);
        $curSha = hash('sha256', $original);
        if (!empty($params['expected_sha256']) && !hash_equals(strtolower((string) $params['expected_sha256']), strtolower($curSha))) {
            throw new AgentBridgeException(409, 'sha256_mismatch', 'File changed on server.', ['expected' => $params['expected_sha256'], 'actual' => $curSha]);
        }
        $updated = $original;
        $failures = [];
        $applied = 0;
        foreach ($params['edits'] as $idx => $edit) {
            if (!is_array($edit) || !isset($edit['target']) || !is_string($edit['target']) || $edit['target'] === '') {
                $failures[] = ['index' => $idx, 'reason' => 'invalid_target'];
                continue;
            }
            $target = $edit['target'];
            $replacement = isset($edit['replacement']) && is_string($edit['replacement']) ? $edit['replacement'] : '';
            $allowMulti = (bool) ($edit['allow_multiple'] ?? false);
            $count = substr_count($updated, $target);
            if ($count === 0) {
                $failures[] = ['index' => $idx, 'reason' => 'target_not_found'];
                continue;
            }
            if ($count > 1 && !$allowMulti) {
                $failures[] = ['index' => $idx, 'reason' => 'ambiguous_multiple_matches', 'matches' => $count];
                continue;
            }
            if ($allowMulti) {
                $updated = str_replace($target, $replacement, $updated);
                $applied += $count;
            } else {
                $pos = strpos($updated, $target);
                $updated = substr_replace($updated, $replacement, (int) $pos, strlen($target));
                $applied++;
            }
        }
        if ($failures !== []) {
            throw new AgentBridgeException(422, 'patch_failed', 'One or more edits failed.', ['path' => $resolved['rel'], 'failures' => $failures]);
        }
        if ((bool) ($params['validate_php'] ?? true) && str_ends_with(strtolower($resolved['rel']), '.php')) {
            AgentBridgeUtil::validatePhpSyntax($updated);
        }
        return [
            'resolved' => $resolved,
            'original' => $original,
            'updated' => $updated,
            'applied' => $applied,
            'old_sha256' => $curSha,
            'new_sha256' => hash('sha256', $updated),
        ];
    }

    public function patch(array $params): array
    {
        $prep = $this->preparePatch($params);
        $resolved = $prep['resolved'];
        $dryRun = (bool) ($params['dry_run'] ?? false);
        $backupId = null;
        if (!$dryRun) {
            if ((bool) ($params['backup'] ?? true)) {
                $backupId = $this->createBackup($resolved['rel'], $resolved['abs'], 'patch');
            }
            AgentBridgeUtil::atomicWrite($resolved['abs'], $prep['updated']);
            AgentBridgeUtil::invalidateOpcache($resolved['abs']);
        }
        return [
            'path' => $resolved['rel'],
            'dry_run' => $dryRun,
            'replacements' => $prep['applied'],
            'old_size' => strlen($prep['original']),
            'new_size' => strlen($prep['updated']),
            'old_sha256' => $prep['old_sha256'],
            'new_sha256' => $prep['new_sha256'],
            'diff_preview' => AgentBridgeUtil::computeUnifiedPreview($prep['original'], $prep['updated'], $resolved['rel']),
            'backup_id' => $backupId,
        ];
    }

    public function mkdir(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''), true);
        if ($resolved['rel'] === '') {
            throw new AgentBridgeException(400, 'invalid_path', 'path is required.');
        }
        $created = !is_dir($resolved['abs']);
        AgentBridgeUtil::ensureDir($resolved['abs']);
        return ['path' => $resolved['rel'], 'created' => $created];
    }

    public function move(array $params): array
    {
        $from = $this->resolvePath((string) ($params['from'] ?? ''), true);
        $to = $this->resolvePath((string) ($params['to'] ?? ''), true);
        if (!file_exists($from['abs'])) {
            throw new AgentBridgeException(404, 'source_not_found', 'Source does not exist.');
        }
        $backupId = null;
        if (file_exists($to['abs'])) {
            if (!($params['overwrite'] ?? false)) {
                throw new AgentBridgeException(409, 'destination_exists', 'Destination already exists.');
            }
            if (is_file($to['abs']) && (bool) ($params['backup'] ?? true)) {
                $backupId = $this->createBackup($to['rel'], $to['abs'], 'move_overwrite');
            }
        }
        AgentBridgeUtil::ensureDir(dirname($to['abs']));
        if (!@rename($from['abs'], $to['abs'])) {
            throw new AgentBridgeException(500, 'move_failed', 'Failed to move path.');
        }
        AgentBridgeUtil::invalidateOpcache($to['abs']);
        return ['from' => $from['rel'], 'to' => $to['rel'], 'backup_id' => $backupId];
    }

    public function copy(array $params): array
    {
        $from = $this->resolvePath((string) ($params['from'] ?? ''), false);
        $to = $this->resolvePath((string) ($params['to'] ?? ''), true);
        if (!is_file($from['abs'])) {
            throw new AgentBridgeException(404, 'source_not_found', 'Source file not found.');
        }
        $backupId = null;
        if (is_file($to['abs'])) {
            if (!($params['overwrite'] ?? false)) {
                throw new AgentBridgeException(409, 'destination_exists', 'Destination already exists.');
            }
            if ((bool) ($params['backup'] ?? true)) {
                $backupId = $this->createBackup($to['rel'], $to['abs'], 'copy_overwrite');
            }
        }
        AgentBridgeUtil::ensureDir(dirname($to['abs']));
        if (!@copy($from['abs'], $to['abs'])) {
            throw new AgentBridgeException(500, 'copy_failed', 'Failed to copy file.');
        }
        AgentBridgeUtil::invalidateOpcache($to['abs']);
        return ['from' => $from['rel'], 'to' => $to['rel'], 'backup_id' => $backupId];
    }

    public function delete(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''), true);
        if ($resolved['rel'] === '') {
            throw new AgentBridgeException(400, 'invalid_path', 'Cannot delete jail root.');
        }
        if (!file_exists($resolved['abs'])) {
            throw new AgentBridgeException(404, 'path_not_found', 'Path does not exist.');
        }
        if (is_dir($resolved['abs'])) {
            $recursive = (bool) ($params['recursive'] ?? false);
            if (!$recursive) {
                if (!@rmdir($resolved['abs'])) {
                    throw new AgentBridgeException(409, 'dir_not_empty', 'Directory is not empty. Pass recursive: true to delete recursively.');
                }
                return ['path' => $resolved['rel'], 'type' => 'dir', 'deleted' => true, 'backup_id' => null];
            }
            // Backup directory as ZIP before recursive delete
            $backupId = null;
            if ((bool) ($params['backup'] ?? true)) {
                AgentBridgeUtil::ensureDir($this->backupDir);
                $backupId = AgentBridgeUtil::generateId('bk_');
                AgentBridgeZip::create($this->backupDir . '/' . $backupId . '.zip', [['abs' => $resolved['abs'], 'rel' => $resolved['rel']]]);
                AgentBridgeUtil::atomicWrite($this->backupDir . '/' . $backupId . '.json', AgentBridgeUtil::jsonEncode([
                    'backup_id' => $backupId,
                    'path' => $resolved['rel'],
                    'type' => 'dir_zip',
                    'reason' => 'delete_recursive',
                    'created_at' => gmdate('c'),
                ]));
            }
            $this->rrmdir($resolved['abs']);
            return ['path' => $resolved['rel'], 'type' => 'dir', 'deleted' => true, 'recursive' => true, 'backup_id' => $backupId];
        }
        $backupId = (bool) ($params['backup'] ?? true) ? $this->createBackup($resolved['rel'], $resolved['abs'], 'delete') : null;
        if (!@unlink($resolved['abs'])) {
            throw new AgentBridgeException(500, 'delete_failed', 'Failed to delete file.');
        }
        AgentBridgeUtil::invalidateOpcache($resolved['abs']);
        return ['path' => $resolved['rel'], 'type' => 'file', 'deleted' => true, 'backup_id' => $backupId];
    }

    public function chmod(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''), true);
        if (!file_exists($resolved['abs'])) {
            throw new AgentBridgeException(404, 'path_not_found', 'Path does not exist.');
        }
        $modeStr = trim((string) ($params['mode'] ?? ''));
        if (!preg_match('/^[0-7]{3,4}$/', $modeStr)) {
            throw new AgentBridgeException(400, 'invalid_mode', 'mode must be octal string like 0644 or 755.');
        }
        $ok = @chmod($resolved['abs'], intval($modeStr, 8));
        return ['path' => $resolved['rel'], 'mode' => $modeStr, 'changed' => $ok];
    }

    public function touch(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''), true);
        AgentBridgeUtil::ensureDir(dirname($resolved['abs']));
        $mtime = isset($params['mtime']) ? (int) $params['mtime'] : time();
        $ok = @touch($resolved['abs'], $mtime);
        return ['path' => $resolved['rel'], 'touched' => $ok, 'mtime' => gmdate('c', $mtime)];
    }

    // ------------------------------------------------------------ Chunked Transfer

    public function uploadChunk(array $params): array
    {
        $uploadId = trim((string) ($params['upload_id'] ?? ''));
        if (!preg_match('/^[A-Za-z0-9_-]{8,64}$/', $uploadId)) {
            throw new AgentBridgeException(400, 'invalid_upload_id', 'Invalid upload_id.');
        }
        $index = max(0, (int) ($params['chunk_index'] ?? -1));
        $data = base64_decode((string) ($params['data_b64'] ?? ''), true);
        if ($data === false || strlen($data) > 4 * 1024 * 1024) {
            throw new AgentBridgeException(400, 'invalid_chunk', 'Invalid or oversized base64 chunk (max 4 MB).');
        }
        $dir = $this->uploadDir . '/' . $uploadId;
        AgentBridgeUtil::ensureDir($dir);
        AgentBridgeUtil::atomicWrite($dir . '/' . str_pad((string) $index, 6, '0', STR_PAD_LEFT) . '.part', $data);
        return ['upload_id' => $uploadId, 'chunk_index' => $index, 'bytes' => strlen($data)];
    }

    public function uploadCommit(array $params): array
    {
        $uploadId = trim((string) ($params['upload_id'] ?? ''));
        if (!preg_match('/^[A-Za-z0-9_-]{8,64}$/', $uploadId)) {
            throw new AgentBridgeException(400, 'invalid_upload_id', 'Invalid upload_id.');
        }
        $totalChunks = max(1, (int) ($params['total_chunks'] ?? 0));
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''), true);
        if ($resolved['rel'] === '') {
            throw new AgentBridgeException(400, 'invalid_path', 'path is required.');
        }
        $dir = $this->uploadDir . '/' . $uploadId;
        if (!is_dir($dir)) {
            throw new AgentBridgeException(404, 'upload_not_found', 'No chunks found for upload_id.');
        }

        AgentBridgeUtil::ensureDir(dirname($resolved['abs']));
        $tmp = dirname($resolved['abs']) . '/.ab_up_' . bin2hex(random_bytes(8));
        $out = @fopen($tmp, 'wb');
        if ($out === false) {
            throw new AgentBridgeException(500, 'write_failed', 'Unable to open temporary assembly file.');
        }
        $ctx = hash_init('sha256');
        $totalBytes = 0;
        for ($i = 0; $i < $totalChunks; $i++) {
            $partFile = $dir . '/' . str_pad((string) $i, 6, '0', STR_PAD_LEFT) . '.part';
            if (!is_file($partFile)) {
                fclose($out);
                @unlink($tmp);
                throw new AgentBridgeException(400, 'missing_chunk', "Missing chunk index {$i}.");
            }
            $chunk = (string) @file_get_contents($partFile);
            fwrite($out, $chunk);
            hash_update($ctx, $chunk);
            $totalBytes += strlen($chunk);
        }
        fclose($out);
        $actualSha = hash_final($ctx);

        if (!empty($params['expected_sha256']) && !hash_equals(strtolower((string) $params['expected_sha256']), strtolower($actualSha))) {
            @unlink($tmp);
            throw new AgentBridgeException(409, 'sha256_mismatch', 'Assembled file SHA-256 mismatch.', ['expected' => $params['expected_sha256'], 'actual' => $actualSha]);
        }
        if ((bool) ($params['validate_php'] ?? true) && str_ends_with(strtolower($resolved['rel']), '.php')) {
            try {
                AgentBridgeUtil::validatePhpSyntax((string) @file_get_contents($tmp));
            } catch (AgentBridgeException $e) {
                @unlink($tmp);
                throw $e;
            }
        }
        $exists = is_file($resolved['abs']);
        $backupId = ($exists && (bool) ($params['backup'] ?? true)) ? $this->createBackup($resolved['rel'], $resolved['abs'], 'upload') : null;
        if (!@rename($tmp, $resolved['abs'])) {
            @unlink($tmp);
            throw new AgentBridgeException(500, 'rename_failed', 'Failed to commit uploaded file.');
        }
        AgentBridgeUtil::invalidateOpcache($resolved['abs']);
        $this->rrmdir($dir);
        return ['path' => $resolved['rel'], 'created' => !$exists, 'size' => $totalBytes, 'sha256' => $actualSha, 'chunks' => $totalChunks, 'backup_id' => $backupId];
    }

    public function downloadChunk(array $params): array
    {
        $resolved = $this->resolvePath((string) ($params['path'] ?? ''));
        if (!is_file($resolved['abs'])) {
            throw new AgentBridgeException(404, 'file_not_found', 'File not found.');
        }
        $totalSize = (int) (@filesize($resolved['abs']) ?: 0);
        $offset = max(0, (int) ($params['offset'] ?? 0));
        $length = max(1, min(2 * 1024 * 1024, (int) ($params['length'] ?? 512 * 1024)));
        $fh = @fopen($resolved['abs'], 'rb');
        if ($fh === false) {
            throw new AgentBridgeException(500, 'read_failed', 'Unable to open file.');
        }
        if ($offset > 0) {
            fseek($fh, $offset);
        }
        $data = (string) fread($fh, $length);
        $nextOffset = (int) ftell($fh);
        $eof = feof($fh) || $nextOffset >= $totalSize;
        fclose($fh);
        $sha = $offset === 0 && $totalSize <= 100 * 1024 * 1024 ? (@hash_file('sha256', $resolved['abs']) ?: null) : null;
        return [
            'path' => $resolved['rel'],
            'offset' => $offset,
            'next_offset' => $nextOffset,
            'bytes_read' => strlen($data),
            'total_size' => $totalSize,
            'eof' => $eof,
            'sha256' => $sha,
            'data_b64' => base64_encode($data),
        ];
    }

    // ------------------------------------------------------------ Backups & Releases

    public function createBackup(string $relPath, string $absPath, string $reason): string
    {
        AgentBridgeUtil::ensureDir($this->backupDir);
        $backupId = AgentBridgeUtil::generateId('bk_');
        if (!@copy($absPath, $this->backupDir . '/' . $backupId . '.bak')) {
            throw new AgentBridgeException(500, 'backup_failed', 'Failed to create backup.');
        }
        AgentBridgeUtil::atomicWrite($this->backupDir . '/' . $backupId . '.json', AgentBridgeUtil::jsonEncode([
            'backup_id' => $backupId,
            'path' => $relPath,
            'reason' => $reason,
            'size' => (int) (@filesize($absPath) ?: 0),
            'sha256' => (string) (@hash_file('sha256', $absPath) ?: ''),
            'created_at' => gmdate('c'),
        ]));
        return $backupId;
    }

    public function listBackups(array $params): array
    {
        if (!is_dir($this->backupDir)) {
            return ['count' => 0, 'backups' => []];
        }
        $filter = !empty($params['path']) ? AgentBridgeUtil::normalizeRelPath((string) $params['path']) : '';
        $limit = max(1, min(500, (int) ($params['limit'] ?? 50)));
        $files = @glob($this->backupDir . '/*.json') ?: [];
        rsort($files);
        $out = [];
        foreach ($files as $f) {
            $meta = json_decode((string) @file_get_contents($f), true);
            if (!is_array($meta) || !isset($meta['backup_id'], $meta['path'])) {
                continue;
            }
            if ($filter !== '' && $meta['path'] !== $filter) {
                continue;
            }
            $out[] = $meta;
            if (count($out) >= $limit) {
                break;
            }
        }
        return ['count' => count($out), 'backups' => $out];
    }

    public function rollback(array $params): array
    {
        $id = (string) ($params['backup_id'] ?? '');
        if (!preg_match('/^bk_[0-9]{8}_[0-9]{6}_[a-f0-9]{12}$/', $id)) {
            throw new AgentBridgeException(400, 'invalid_backup_id', 'Invalid backup_id.');
        }
        $metaFile = $this->backupDir . '/' . $id . '.json';
        $bakFile = $this->backupDir . '/' . $id . '.bak';
        if (!is_file($metaFile) || !is_file($bakFile)) {
            throw new AgentBridgeException(404, 'backup_not_found', 'Backup not found.');
        }
        $meta = json_decode((string) @file_get_contents($metaFile), true);
        $resolved = $this->resolvePath((string) $meta['path'], true);
        $bytes = (string) @file_get_contents($bakFile);
        if ((bool) ($params['validate_php'] ?? true) && str_ends_with(strtolower($resolved['rel']), '.php')) {
            AgentBridgeUtil::validatePhpSyntax($bytes);
        }
        $preBackupId = (is_file($resolved['abs']) && (bool) ($params['backup'] ?? true)) ? $this->createBackup($resolved['rel'], $resolved['abs'], 'pre_rollback') : null;
        AgentBridgeUtil::ensureDir(dirname($resolved['abs']));
        AgentBridgeUtil::atomicWrite($resolved['abs'], $bytes);
        AgentBridgeUtil::invalidateOpcache($resolved['abs']);
        return ['restored_backup_id' => $id, 'path' => $resolved['rel'], 'size' => strlen($bytes), 'sha256' => hash('sha256', $bytes), 'pre_rollback_backup_id' => $preBackupId];
    }

    public function deployBatch(array $params, array $scopes): array
    {
        $writes = isset($params['writes']) && is_array($params['writes']) ? $params['writes'] : [];
        $patches = isset($params['patches']) && is_array($params['patches']) ? $params['patches'] : [];
        $deletes = isset($params['deletes']) && is_array($params['deletes']) ? $params['deletes'] : [];
        $label = substr(trim((string) ($params['label'] ?? 'batch-deploy')), 0, 80);

        if ($deletes !== [] && !in_array('delete', $scopes, true)) {
            throw new AgentBridgeException(403, 'scope_denied', 'delete scope is required when deletes are present.');
        }
        if ($writes === [] && $patches === [] && $deletes === []) {
            throw new AgentBridgeException(400, 'empty_batch', 'Provide writes, patches, or deletes.');
        }

        // Phase 1: Pre-validate everything in memory before touching disk
        $stagedWrites = [];
        foreach ($writes as $w) {
            $res = $this->resolvePath((string) ($w['path'] ?? ''), true);
            $enc = strtolower((string) ($w['encoding'] ?? 'utf-8'));
            $bytes = $enc === 'base64' ? base64_decode((string) ($w['content'] ?? ''), true) : (string) ($w['content'] ?? '');
            if ($bytes === false) {
                throw new AgentBridgeException(400, 'invalid_base64', 'Invalid base64 in ' . $res['rel']);
            }
            if (is_file($res['abs']) && !empty($w['expected_sha256'])) {
                $curSha = (string) (@hash_file('sha256', $res['abs']) ?: '');
                if (!hash_equals(strtolower((string) $w['expected_sha256']), strtolower($curSha))) {
                    throw new AgentBridgeException(409, 'sha256_mismatch', 'SHA-256 mismatch on ' . $res['rel']);
                }
            }
            if ((bool) ($w['validate_php'] ?? true) && str_ends_with(strtolower($res['rel']), '.php')) {
                AgentBridgeUtil::validatePhpSyntax($bytes);
            }
            $stagedWrites[] = ['resolved' => $res, 'bytes' => $bytes];
        }

        $stagedPatches = [];
        foreach ($patches as $p) {
            $stagedPatches[] = $this->preparePatch($p);
        }

        $stagedDeletes = [];
        foreach ($deletes as $d) {
            $res = $this->resolvePath(is_string($d) ? $d : (string) ($d['path'] ?? ''), true);
            if (is_file($res['abs'])) {
                $stagedDeletes[] = $res;
            }
        }

        // Phase 2: Snapshot & Apply atomically per file under one Release ID
        $releaseId = AgentBridgeUtil::generateId('rel_');
        $manifest = [
            'release_id' => $releaseId,
            'label' => $label,
            'created_at' => gmdate('c'),
            'backups' => [],
            'created_files' => [],
            'deleted_files' => [],
            'modified_files' => [],
        ];

        foreach ($stagedWrites as $item) {
            $res = $item['resolved'];
            if (is_file($res['abs'])) {
                $bk = $this->createBackup($res['rel'], $res['abs'], 'release:' . $releaseId);
                $manifest['backups'][] = ['path' => $res['rel'], 'backup_id' => $bk];
                $manifest['modified_files'][] = $res['rel'];
            } else {
                $manifest['created_files'][] = $res['rel'];
            }
            AgentBridgeUtil::ensureDir(dirname($res['abs']));
            AgentBridgeUtil::atomicWrite($res['abs'], $item['bytes']);
            AgentBridgeUtil::invalidateOpcache($res['abs']);
        }

        foreach ($stagedPatches as $prep) {
            $res = $prep['resolved'];
            $bk = $this->createBackup($res['rel'], $res['abs'], 'release:' . $releaseId);
            $manifest['backups'][] = ['path' => $res['rel'], 'backup_id' => $bk];
            $manifest['modified_files'][] = $res['rel'];
            AgentBridgeUtil::atomicWrite($res['abs'], $prep['updated']);
            AgentBridgeUtil::invalidateOpcache($res['abs']);
        }

        foreach ($stagedDeletes as $res) {
            $bk = $this->createBackup($res['rel'], $res['abs'], 'release_delete:' . $releaseId);
            $manifest['backups'][] = ['path' => $res['rel'], 'backup_id' => $bk];
            $manifest['deleted_files'][] = $res['rel'];
            @unlink($res['abs']);
            AgentBridgeUtil::invalidateOpcache($res['abs']);
        }

        AgentBridgeUtil::ensureDir($this->releaseDir);
        AgentBridgeUtil::atomicWrite($this->releaseDir . '/' . $releaseId . '.json', AgentBridgeUtil::jsonEncode($manifest));
        return $manifest;
    }

    public function listReleases(array $params): array
    {
        if (!is_dir($this->releaseDir)) {
            return ['count' => 0, 'releases' => []];
        }
        $limit = max(1, min(200, (int) ($params['limit'] ?? 30)));
        $files = @glob($this->releaseDir . '/*.json') ?: [];
        rsort($files);
        $out = [];
        foreach ($files as $f) {
            $d = json_decode((string) @file_get_contents($f), true);
            if (is_array($d)) {
                $out[] = $d;
                if (count($out) >= $limit) {
                    break;
                }
            }
        }
        return ['count' => count($out), 'releases' => $out];
    }

    public function rollbackRelease(array $params): array
    {
        $releaseId = trim((string) ($params['release_id'] ?? ''));
        if (!preg_match('/^rel_[0-9]{8}_[0-9]{6}_[a-f0-9]{12}$/', $releaseId)) {
            throw new AgentBridgeException(400, 'invalid_release_id', 'Invalid release_id format.');
        }
        $relFile = $this->releaseDir . '/' . $releaseId . '.json';
        if (!is_file($relFile)) {
            throw new AgentBridgeException(404, 'release_not_found', 'Release not found.');
        }
        $manifest = json_decode((string) @file_get_contents($relFile), true);
        $restored = [];
        $removed = [];

        foreach ((array) ($manifest['backups'] ?? []) as $entry) {
            if (!is_array($entry) || empty($entry['backup_id'])) {
                continue;
            }
            $r = $this->rollback(['backup_id' => (string) $entry['backup_id'], 'backup' => false, 'validate_php' => false]);
            $restored[] = $r['path'];
        }
        foreach ((array) ($manifest['created_files'] ?? []) as $relPath) {
            $res = $this->resolvePath((string) $relPath, true);
            if (is_file($res['abs']) && @unlink($res['abs'])) {
                AgentBridgeUtil::invalidateOpcache($res['abs']);
                $removed[] = $res['rel'];
            }
        }
        return ['release_id' => $releaseId, 'restored_files' => $restored, 'removed_created_files' => $removed];
    }

    private function rrmdir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (@scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $p = $dir . '/' . $item;
            if (is_dir($p) && !is_link($p)) {
                $this->rrmdir($p);
            } else {
                @unlink($p);
            }
        }
        @rmdir($dir);
    }
}

/**
 * Smart Shell & In-Process PHP Runtime (works even when cPanel disables exec/proc_open).
 */
final class AgentBridgeShell
{
    public static function capabilities(AgentBridgeFs $fs): array
    {
        $fns = ['proc_open', 'exec', 'shell_exec', 'passthru', 'popen', 'system'];
        $enabled = [];
        foreach ($fns as $fn) {
            $enabled[$fn] = AgentBridgeUtil::isFunctionCallable($fn);
        }
        $phpCandidates = array_unique(array_filter([
            defined('PHP_BINARY') ? PHP_BINARY : '',
            '/usr/local/bin/php',
            '/usr/bin/php',
            '/opt/cpanel/ea-php83/root/usr/bin/php',
            '/opt/cpanel/ea-php82/root/usr/bin/php',
            '/opt/cpanel/ea-php81/root/usr/bin/php',
        ]));
        $phpCli = null;
        foreach ($phpCandidates as $cand) {
            if ($cand !== '' && @is_file($cand) && @is_executable($cand)) {
                $phpCli = $cand;
                break;
            }
        }
        $anyShell = in_array(true, $enabled, true);
        $tools = ['composer' => false, 'git' => false, 'wp' => false, 'npm' => false, 'node' => false];
        if ($anyShell && $enabled['exec']) {
            $checker = PHP_OS_FAMILY === 'Windows' ? 'where ' : 'command -v ';
            foreach (array_keys($tools) as $tool) {
                $out = [];
                $code = 1;
                @exec($checker . escapeshellarg($tool) . ' 2>&1', $out, $code);
                $tools[$tool] = ($code === 0 && $out !== []);
            }
        }

        return [
            'os' => PHP_OS_FAMILY,
            'php_version' => PHP_VERSION,
            'sapi' => PHP_SAPI,
            'php_cli' => $phpCli,
            'shell_available' => $anyShell,
            'shell_functions' => $enabled,
            'php_run_available' => true,
            'disable_functions' => AgentBridgeUtil::disabledFunctions(),
            'open_basedir' => (string) ini_get('open_basedir'),
            'cwd' => $fs->rootReal(),
            'tools' => $tools,
        ];
    }

    public static function execCommand(array $params, AgentBridgeFs $fs): array
    {
        $command = trim((string) ($params['command'] ?? ''));
        if ($command === '') {
            throw new AgentBridgeException(400, 'command_required', 'command is required.');
        }
        $caps = self::capabilities($fs);
        if (!$caps['shell_available']) {
            throw new AgentBridgeException(501, 'shell_disabled_on_host', 'All OS shell functions are disabled on this host. Use php.run instead.', ['capabilities' => $caps]);
        }

        $cwdResolved = $fs->resolvePath((string) ($params['cwd'] ?? ''));
        $cwd = is_dir($cwdResolved['abs']) ? $cwdResolved['abs'] : $fs->rootReal();
        $timeoutSec = max(1, min(120, (int) ($params['timeout'] ?? 30)));
        $t0 = microtime(true);

        if ($caps['shell_functions']['proc_open']) {
            $descriptors = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
            $proc = @proc_open($command, $descriptors, $pipes, $cwd);
            if (!is_resource($proc)) {
                throw new AgentBridgeException(500, 'proc_open_failed', 'Failed to spawn shell process.');
            }
            fclose($pipes[0]);
            stream_set_blocking($pipes[1], false);
            stream_set_blocking($pipes[2], false);
            $stdout = '';
            $stderr = '';
            $timedOut = false;
            $deadline = microtime(true) + $timeoutSec;

            while (true) {
                $stdout .= (string) stream_get_contents($pipes[1]);
                $stderr .= (string) stream_get_contents($pipes[2]);
                $status = proc_get_status($proc);
                if (!$status['running']) {
                    break;
                }
                if (microtime(true) > $deadline) {
                    $timedOut = true;
                    @proc_terminate($proc);
                    break;
                }
                usleep(20000);
            }
            $stdout .= (string) stream_get_contents($pipes[1]);
            $stderr .= (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exitCode = proc_close($proc);

            return [
                'backend' => 'proc_open',
                'cwd' => $cwdResolved['rel'],
                'exit_code' => $timedOut ? 124 : $exitCode,
                'timed_out' => $timedOut,
                'stdout' => substr($stdout, 0, 512 * 1024),
                'stderr' => substr($stderr, 0, 256 * 1024),
                'duration_ms' => round((microtime(true) - $t0) * 1000, 2),
            ];
        }

        $prevCwd = @getcwd();
        @chdir($cwd);
        $stdout = '';
        $exitCode = 0;
        if ($caps['shell_functions']['exec']) {
            $lines = [];
            @exec($command . ' 2>&1', $lines, $exitCode);
            $stdout = implode("\n", $lines);
            $backend = 'exec';
        } elseif ($caps['shell_functions']['shell_exec']) {
            $stdout = (string) (@shell_exec($command . ' 2>&1') ?? '');
            $backend = 'shell_exec';
        } else {
            $ph = @popen($command . ' 2>&1', 'r');
            if ($ph) {
                $stdout = (string) stream_get_contents($ph);
                $exitCode = (int) pclose($ph);
            }
            $backend = 'popen';
        }
        if (is_string($prevCwd) && $prevCwd !== '') {
            @chdir($prevCwd);
        }

        return [
            'backend' => $backend,
            'cwd' => $cwdResolved['rel'],
            'exit_code' => $exitCode,
            'timed_out' => false,
            'stdout' => substr($stdout, 0, 512 * 1024),
            'stderr' => '',
            'duration_ms' => round((microtime(true) - $t0) * 1000, 2),
        ];
    }

    public static function runPhp(array $params, AgentBridgeFs $fs): array
    {
        $code = (string) ($params['code'] ?? '');
        if (trim($code) === '') {
            throw new AgentBridgeException(400, 'code_required', 'code is required.');
        }
        $cleanCode = (string) preg_replace('/^\s*<\?(?:php)?\s*/i', '', $code);
        AgentBridgeUtil::validatePhpSyntax("<?php\n" . $cleanCode);

        $cwdResolved = $fs->resolvePath((string) ($params['cwd'] ?? ''));
        $prevCwd = @getcwd();
        if (is_dir($cwdResolved['abs'])) {
            @chdir($cwdResolved['abs']);
        }

        $t0 = microtime(true);
        $memStart = memory_get_usage(true);
        $obLevel = ob_get_level();
        ob_start();
        $returnVal = null;
        $error = null;

        try {
            $returnVal = eval($cleanCode);
        } catch (Throwable $e) {
            $error = [
                'class' => $e::class,
                'message' => AgentBridgeUtil::redactSecrets($e->getMessage()),
                'file' => $e->getFile(),
                'line' => $e->getLine(),
            ];
        }

        $output = '';
        while (ob_get_level() > $obLevel) {
            $output = (string) ob_get_clean() . $output;
        }
        if (is_string($prevCwd) && $prevCwd !== '') {
            @chdir($prevCwd);
        }

        $encodedRet = $returnVal;
        if (is_resource($returnVal) || is_object($returnVal)) {
            $encodedRet = json_decode(AgentBridgeUtil::jsonEncode($returnVal), true) ?? ('[' . get_debug_type($returnVal) . ']');
        }

        return [
            'ok' => $error === null,
            'output' => AgentBridgeUtil::redactSecrets(substr($output, 0, 512 * 1024)),
            'return_value' => $encodedRet,
            'error' => $error,
            'memory_delta_bytes' => max(0, memory_get_usage(true) - $memStart),
            'duration_ms' => round((microtime(true) - $t0) * 1000, 2),
        ];
    }
}

final class AgentBridgeLogs
{
    public function __construct(
        private readonly string $rootReal,
        private readonly string $runtimeDir,
        private readonly AgentBridgeEnv $env,
        private readonly AgentBridgeFs $fs
    ) {
    }

    public function discover(): array
    {
        $seen = [];
        $logs = [];
        $addLog = static function (string $id, string $abs, string $source) use (&$seen, &$logs): void {
            $real = @realpath($abs);
            if ($real === false || !is_file($real) || !is_readable($real)) {
                return;
            }
            $norm = str_replace('\\', '/', $real);
            $key = DIRECTORY_SEPARATOR === '\\' ? strtolower($norm) : $norm;
            if (isset($seen[$key])) {
                return;
            }
            $seen[$key] = true;
            $logs[] = ['path' => $id, 'source' => $source, 'size' => (int) (@filesize($real) ?: 0), 'mtime' => ($m = @filemtime($real)) !== false ? gmdate('c', $m) : null];
        };

        $skip = ['uploads', 'vendor', 'node_modules', '_vault', '.agent-bridge', '.git'];
        $walk = function (string $absDir, string $relDir, int $depth) use (&$walk, $addLog, $skip): void {
            if ($depth > 6) {
                return;
            }
            foreach (@scandir($absDir) ?: [] as $name) {
                if ($name === '.' || $name === '..') {
                    continue;
                }
                $childRel = $relDir === '' ? $name : ($relDir . '/' . $name);
                $lowerRel = strtolower($childRel);
                foreach ($skip as $s) {
                    if ($lowerRel === $s || str_starts_with($lowerRel, $s . '/')) {
                        continue 2;
                    }
                }
                $childAbs = $absDir . '/' . $name;
                if (is_link($childAbs)) {
                    continue;
                }
                if (is_dir($childAbs)) {
                    $walk($childAbs, $childRel, $depth + 1);
                    continue;
                }
                $lower = strtolower($name);
                if ($lower === 'error_log' || str_ends_with($lower, '.log')) {
                    $addLog($childRel, $childAbs, 'project');
                }
            }
        };
        $walk($this->rootReal, '', 0);

        $auditFile = $this->runtimeDir . '/audit.jsonl';
        if (is_file($auditFile)) {
            $addLog('@audit', $auditFile, 'hub_audit');
        }
        $iniLog = trim((string) @ini_get('error_log'));
        if ($iniLog !== '' && $iniLog !== 'syslog' && @is_file($iniLog) && @is_readable($iniLog)) {
            $addLog('@php_error_log', $iniLog, 'php_ini');
        }
        usort($logs, static fn(array $a, array $b): int => strcmp((string) ($b['mtime'] ?? ''), (string) ($a['mtime'] ?? '')));
        return ['count' => count($logs), 'logs' => $logs];
    }

    private function resolveLogPath(string $path): array
    {
        if ($path === '@audit') {
            return ['path' => '@audit', 'abs' => $this->runtimeDir . '/audit.jsonl', 'virtual' => true];
        }
        if ($path === '@php_error_log') {
            $iniLog = trim((string) @ini_get('error_log'));
            if ($iniLog === '' || $iniLog === 'syslog' || !@is_file($iniLog)) {
                throw new AgentBridgeException(404, 'log_not_found', 'PHP error_log is not accessible.');
            }
            return ['path' => '@php_error_log', 'abs' => $iniLog, 'virtual' => true];
        }
        $norm = AgentBridgeUtil::normalizeRelPath($path);
        $base = strtolower(basename($norm));
        if ($base !== 'error_log' && !str_ends_with($base, '.log')) {
            throw new AgentBridgeException(403, 'invalid_log_file', 'Only error_log, *.log, @audit, and @php_error_log are allowed.');
        }
        $resolved = $this->fs->resolvePath($norm);
        return ['path' => $resolved['rel'], 'abs' => $resolved['abs'], 'virtual' => false];
    }

    public function tail(array $params): array
    {
        $log = $this->resolveLogPath((string) ($params['path'] ?? ''));
        if (!is_file($log['abs'])) {
            throw new AgentBridgeException(404, 'log_not_found', 'Log file not found.');
        }
        $linesLimit = max(1, min(1000, (int) ($params['lines'] ?? 100)));
        $contains = (string) ($params['contains'] ?? '');
        $regex = (string) ($params['regex'] ?? '');
        $redact = (bool) ($params['redact'] ?? true);
        if ($regex !== '' && @preg_match($regex, '') === false) {
            throw new AgentBridgeException(400, 'invalid_regex', 'Invalid regex pattern.');
        }

        $fileSize = (int) (@filesize($log['abs']) ?: 0);
        $fp = @fopen($log['abs'], 'rb');
        if ($fp === false) {
            throw new AgentBridgeException(500, 'log_open_failed', 'Unable to open log file.');
        }
        $lines = [];
        $sinceOffset = isset($params['since_offset']) ? (int) $params['since_offset'] : null;

        if ($sinceOffset !== null && $sinceOffset >= 0) {
            if ($sinceOffset > $fileSize) {
                $sinceOffset = 0;
            }
            fseek($fp, $sinceOffset);
            $chunk = (string) fread($fp, 512 * 1024);
            $nextOffset = (int) ftell($fp);
            fclose($fp);
            foreach (preg_split('/\r\n|\r|\n/', $chunk) ?: [] as $line) {
                if ($line === '' || ($contains !== '' && stripos($line, $contains) === false) || ($regex !== '' && @preg_match($regex, $line) !== 1)) {
                    continue;
                }
                $lines[] = $redact ? AgentBridgeUtil::redactSecrets($line) : $line;
                if (count($lines) >= $linesLimit) {
                    break;
                }
            }
            return ['path' => $log['path'], 'file_size' => $fileSize, 'since_offset' => $sinceOffset, 'next_offset' => $nextOffset, 'line_count' => count($lines), 'lines' => $lines];
        }

        $chunkSize = 65536;
        $pos = $fileSize;
        $buffer = '';
        $scanned = 0;
        while ($pos > 0 && count($lines) < $linesLimit && $scanned < 8 * 1024 * 1024) {
            $readSize = min($chunkSize, $pos);
            $pos -= $readSize;
            fseek($fp, $pos);
            $chunk = (string) fread($fp, $readSize);
            $scanned += strlen($chunk);
            $buffer = $chunk . $buffer;
            $parts = explode("\n", $buffer);
            $buffer = (string) array_shift($parts);
            for ($i = count($parts) - 1; $i >= 0; $i--) {
                $line = rtrim($parts[$i], "\r");
                if ($line === '' || ($contains !== '' && stripos($line, $contains) === false) || ($regex !== '' && @preg_match($regex, $line) !== 1)) {
                    continue;
                }
                array_unshift($lines, $redact ? AgentBridgeUtil::redactSecrets($line) : $line);
                if (count($lines) >= $linesLimit) {
                    break;
                }
            }
        }
        if ($pos === 0 && $buffer !== '' && count($lines) < $linesLimit) {
            $line = rtrim($buffer, "\r");
            if ($line !== '' && ($contains === '' || stripos($line, $contains) !== false) && ($regex === '' || @preg_match($regex, $line) === 1)) {
                array_unshift($lines, $redact ? AgentBridgeUtil::redactSecrets($line) : $line);
            }
        }
        fclose($fp);
        return ['path' => $log['path'], 'file_size' => $fileSize, 'next_offset' => $fileSize, 'line_count' => count($lines), 'lines' => $lines];
    }

    public function clear(array $params): array
    {
        $log = $this->resolveLogPath((string) ($params['path'] ?? ''));
        if (!empty($log['virtual'])) {
            throw new AgentBridgeException(403, 'log_clear_denied', 'Clearing system/audit logs is not allowed.');
        }
        if (!is_file($log['abs'])) {
            throw new AgentBridgeException(404, 'log_not_found', 'Log file not found.');
        }
        $sizeBefore = (int) (@filesize($log['abs']) ?: 0);
        $backupId = ((bool) ($params['backup'] ?? true) && $sizeBefore > 0 && $sizeBefore <= 20 * 1024 * 1024)
            ? $this->fs->createBackup($log['path'], $log['abs'], 'log_clear')
            : null;
        $fp = @fopen($log['abs'], 'c+b');
        if ($fp === false) {
            throw new AgentBridgeException(500, 'log_clear_failed', 'Unable to open log file.');
        }
        flock($fp, LOCK_EX);
        ftruncate($fp, 0);
        fflush($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
        return ['path' => $log['path'], 'size_before' => $sizeBefore, 'size_after' => 0, 'backup_id' => $backupId];
    }
}

/**
 * Universal Auto-Discovering SQL Studio (MySQL / MariaDB / PostgreSQL / SQLite).
 * Safely parses .env, wp-config.php, data/config.php, and discovers *.sqlite/*.db files
 * WITHOUT executing untrusted application bootstrap code.
 */
final class AgentBridgeSql
{
    private const IDENT_REGEX = '/^[A-Za-z_][A-Za-z0-9_]*$/';
    private const SENSITIVE_COL_REGEX = '/^(password|password_hash|pass|pass_hash|secret|secret_key|api_key|token|token_hash|refresh_token|otp|otp_code|user_pass)$/i';

    /** @param (callable(string): PDO)|null $pdoResolver */
    public function __construct(
        private readonly string $projectRoot,
        private readonly AgentBridgeEnv $env,
        private readonly AgentBridgeFs $fs,
        private readonly string $backupDir,
        private $pdoResolver = null
    ) {
    }

    /** @return array<string, array<string, mixed>> */
    public function discoverConnections(): array
    {
        $conns = [];

        // 1. _vault/.hub.env explicit DB settings
        if ($this->env->get('DB_NAME') || $this->env->get('DB_DSN')) {
            $conns['default'] = [
                'source' => 'hub_env',
                'driver' => (string) ($this->env->get('DB_DRIVER', 'mysql') ?: 'mysql'),
                'host' => (string) ($this->env->get('DB_HOST', '127.0.0.1') ?: '127.0.0.1'),
                'port' => $this->env->getInt('DB_PORT', 3306, 1, 65535),
                'name' => (string) ($this->env->get('DB_NAME', '') ?: ''),
                'user' => (string) ($this->env->get('DB_USER', '') ?: ''),
                'pass' => (string) ($this->env->get('DB_PASS', '') ?: ''),
                'charset' => (string) ($this->env->get('DB_CHARSET', 'utf8mb4') ?: 'utf8mb4'),
                'dsn' => (string) ($this->env->get('DB_DSN', '') ?: ''),
            ];
        }

        // 2. Project root .env (Laravel / Symfony / custom)
        $dotEnv = $this->projectRoot . '/.env';
        if (is_file($dotEnv) && is_readable($dotEnv)) {
            $kv = $this->parseDotEnv($dotEnv);
            $dbName = $kv['DB_DATABASE'] ?? $kv['DB_NAME'] ?? '';
            if ($dbName !== '') {
                $driver = strtolower((string) ($kv['DB_CONNECTION'] ?? 'mysql'));
                $conns['dotenv'] = [
                    'source' => '.env',
                    'driver' => $driver === 'postgres' ? 'pgsql' : $driver,
                    'host' => $kv['DB_HOST'] ?? '127.0.0.1',
                    'port' => (int) ($kv['DB_PORT'] ?? ($driver === 'pgsql' ? 5432 : 3306)),
                    'name' => $dbName,
                    'user' => $kv['DB_USERNAME'] ?? $kv['DB_USER'] ?? '',
                    'pass' => $kv['DB_PASSWORD'] ?? $kv['DB_PASS'] ?? '',
                    'charset' => 'utf8mb4',
                ];
            }
        }

        // 3. WordPress wp-config.php (safe regex parse, NEVER require() it!)
        $wpCfg = $this->projectRoot . '/wp-config.php';
        if (is_file($wpCfg) && is_readable($wpCfg)) {
            $wp = $this->parseWordPressConfig((string) @file_get_contents($wpCfg));
            if ($wp !== null) {
                $conns['wordpress'] = $wp;
            }
        }

        // 4. data/config.php (legacy Motmaen style)
        $dataCfg = $this->projectRoot . '/data/config.php';
        if (is_file($dataCfg) && is_readable($dataCfg)) {
            try {
                $cfg = @require $dataCfg;
                if (is_array($cfg)) {
                    foreach (['database', 'analytics'] as $slot) {
                        if (isset($cfg[$slot]) && is_array($cfg[$slot]) && !empty($cfg[$slot]['name'])) {
                            $conns[$slot] = [
                                'source' => 'data/config.php',
                                'driver' => (string) ($cfg[$slot]['driver'] ?? 'mysql'),
                                'host' => (string) ($cfg[$slot]['host'] ?? '127.0.0.1'),
                                'port' => (int) ($cfg[$slot]['port'] ?? 3306),
                                'name' => (string) $cfg[$slot]['name'],
                                'user' => (string) ($cfg[$slot]['user'] ?? ''),
                                'pass' => (string) ($cfg[$slot]['pass'] ?? ''),
                                'charset' => (string) ($cfg[$slot]['charset'] ?? 'utf8mb4'),
                            ];
                        }
                    }
                }
            } catch (Throwable) {
            }
        }

        // 5. Auto-discover *.sqlite / *.db files inside root, database/, data/, storage/
        foreach (['', 'database', 'data', 'storage'] as $sub) {
            $dir = $sub === '' ? $this->projectRoot : ($this->projectRoot . '/' . $sub);
            if (!is_dir($dir)) {
                continue;
            }
            foreach (@scandir($dir) ?: [] as $name) {
                if (!preg_match('/\.(sqlite|sqlite3|db)$/i', $name)) {
                    continue;
                }
                $abs = $dir . '/' . $name;
                if (!is_file($abs)) {
                    continue;
                }
                $rel = $sub === '' ? $name : ($sub . '/' . $name);
                $alias = 'sqlite:' . $rel;
                $conns[$alias] = [
                    'source' => 'sqlite_file',
                    'driver' => 'sqlite',
                    'name' => $rel,
                    'path' => $abs,
                    'host' => '',
                    'port' => 0,
                    'user' => '',
                    'pass' => '',
                ];
            }
        }

        return $conns;
    }

    public function listConnections(): array
    {
        $out = [];
        foreach ($this->discoverConnections() as $name => $info) {
            $out[] = [
                'name' => $name,
                'source' => $info['source'],
                'driver' => $info['driver'],
                'host' => $info['host'] ?: null,
                'port' => $info['port'] ?: null,
                'database' => $info['name'],
                'table_prefix' => $info['table_prefix'] ?? null,
            ];
        }
        return ['count' => count($out), 'connections' => $out];
    }

    public function parseWordPressConfig(string $content): ?array
    {
        $extract = static function (string $const) use ($content): ?string {
            if (preg_match('/define\s*\(\s*[\'"]' . preg_quote($const, '/') . '[\'"]\s*,\s*([\'"])((?:\\\\.|(?!\1).)*)\1\s*\)/i', $content, $m) === 1) {
                return stripcslashes($m[2]);
            }
            return null;
        };
        $name = $extract('DB_NAME');
        if ($name === null || $name === '') {
            return null;
        }
        $hostRaw = $extract('DB_HOST') ?? '127.0.0.1';
        $host = $hostRaw;
        $port = 3306;
        if (str_contains($hostRaw, ':')) {
            [$h, $p] = explode(':', $hostRaw, 2);
            if (ctype_digit($p)) {
                $host = $h;
                $port = (int) $p;
            }
        }
        $prefix = 'wp_';
        if (preg_match('/\$table_prefix\s*=\s*[\'"]([A-Za-z0-9_]+)[\'"]/i', $content, $pm) === 1) {
            $prefix = $pm[1];
        }
        return [
            'source' => 'wp-config.php',
            'driver' => 'mysql',
            'host' => $host,
            'port' => $port,
            'name' => $name,
            'user' => $extract('DB_USER') ?? '',
            'pass' => $extract('DB_PASSWORD') ?? '',
            'charset' => $extract('DB_CHARSET') ?? 'utf8mb4',
            'table_prefix' => $prefix,
        ];
    }

    private function parseDotEnv(string $file): array
    {
        $kv = [];
        foreach (@file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
                continue;
            }
            [$k, $v] = array_map('trim', explode('=', $line, 2));
            if (strlen($v) >= 2 && (($v[0] === '"' && $v[strlen($v) - 1] === '"') || ($v[0] === "'" && $v[strlen($v) - 1] === "'"))) {
                $v = substr($v, 1, -1);
            }
            $kv[$k] = $v;
        }
        return $kv;
    }

    public function connect(string $target = 'default'): PDO
    {
        if ($this->pdoResolver !== null) {
            return ($this->pdoResolver)($target);
        }
        $conns = $this->discoverConnections();
        if (str_starts_with($target, 'sqlite:')) {
            $rel = AgentBridgeUtil::normalizeRelPath(substr($target, 7));
            $resolved = $this->fs->resolvePath($rel);
            if (!is_file($resolved['abs'])) {
                throw new AgentBridgeException(404, 'db_not_found', 'SQLite file not found: ' . $rel);
            }
            return new PDO('sqlite:' . $resolved['abs'], null, null, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            ]);
        }
        if ($target === '' || $target === 'default' || $target === 'database') {
            $chosen = $conns['default'] ?? $conns['database'] ?? $conns['dotenv'] ?? $conns['wordpress'] ?? (reset($conns) ?: null);
        } else {
            $chosen = $conns[$target] ?? null;
        }
        if (!is_array($chosen)) {
            throw new AgentBridgeException(503, 'db_not_configured', 'No database connection found for: ' . $target);
        }
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_TIMEOUT => 5,
        ];
        try {
            if ($chosen['driver'] === 'sqlite') {
                return new PDO('sqlite:' . $chosen['path'], null, null, $options);
            }
            $dsn = !empty($chosen['dsn'])
                ? (string) $chosen['dsn']
                : sprintf('%s:host=%s;port=%d;dbname=%s%s', $chosen['driver'], $chosen['host'], (int) $chosen['port'], $chosen['name'], $chosen['driver'] === 'mysql' ? ';charset=' . ($chosen['charset'] ?? 'utf8mb4') : '');
            return new PDO($dsn, (string) $chosen['user'], (string) $chosen['pass'], $options);
        } catch (Throwable $e) {
            throw new AgentBridgeException(503, 'db_connect_failed', 'Database connection failed: ' . AgentBridgeUtil::redactSecrets($e->getMessage()));
        }
    }

    public function tables(array $params): array
    {
        $dbName = (string) ($params['db'] ?? 'default');
        $pdo = $this->connect($dbName);
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $rows = $pdo->query("SELECT name AS table_name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?->fetchAll(PDO::FETCH_ASSOC) ?: [];
            return ['db' => $dbName, 'driver' => $driver, 'count' => count($rows), 'tables' => $rows];
        }
        if ($driver === 'pgsql') {
            $rows = $pdo->query("SELECT tablename AS table_name FROM pg_tables WHERE schemaname='public' ORDER BY tablename")?->fetchAll(PDO::FETCH_ASSOC) ?: [];
            return ['db' => $dbName, 'driver' => $driver, 'count' => count($rows), 'tables' => $rows];
        }
        $rows = $pdo->query('SELECT TABLE_NAME AS table_name, ENGINE AS engine, TABLE_ROWS AS estimated_rows, DATA_LENGTH AS data_bytes, INDEX_LENGTH AS index_bytes, TABLE_COLLATION AS collation FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME')?->fetchAll(PDO::FETCH_ASSOC) ?: [];
        return ['db' => $dbName, 'driver' => $driver, 'count' => count($rows), 'tables' => $rows];
    }

    public function describe(array $params): array
    {
        $table = trim((string) ($params['table'] ?? ''));
        if (!preg_match(self::IDENT_REGEX, $table)) {
            throw new AgentBridgeException(400, 'invalid_table', 'Valid table identifier is required.');
        }
        $pdo = $this->connect((string) ($params['db'] ?? 'default'));
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $cols = $pdo->query('PRAGMA table_info("' . $table . '")')?->fetchAll(PDO::FETCH_ASSOC) ?: [];
            $idx = $pdo->query('PRAGMA index_list("' . $table . '")')?->fetchAll(PDO::FETCH_ASSOC) ?: [];
            $stmt = $pdo->prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name = ?");
            $stmt->execute([$table]);
            $createSql = $stmt->fetchColumn() ?: null;
            if ($cols === [] && !$createSql) {
                throw new AgentBridgeException(404, 'table_not_found', 'Table not found.');
            }
            return ['table' => $table, 'columns' => $cols, 'indexes' => $idx, 'create_sql' => $createSql];
        }
        $q = '`' . $table . '`';
        return [
            'table' => $table,
            'columns' => $pdo->query('SHOW FULL COLUMNS FROM ' . $q)?->fetchAll(PDO::FETCH_ASSOC) ?: [],
            'indexes' => $pdo->query('SHOW INDEX FROM ' . $q)?->fetchAll(PDO::FETCH_ASSOC) ?: [],
            'create_sql' => ($pdo->query('SHOW CREATE TABLE ' . $q)?->fetch(PDO::FETCH_ASSOC) ?: [])['Create Table'] ?? null,
        ];
    }

    /** @return list<string> */
    public function splitStatements(string $sql): array
    {
        $stmts = [];
        $buf = '';
        $len = strlen($sql);
        $i = 0;
        while ($i < $len) {
            $ch = $sql[$i];
            $next = $i + 1 < $len ? $sql[$i + 1] : '';
            if ($ch === '-' && $next === '-') {
                while ($i < $len && $sql[$i] !== "\n") {
                    $i++;
                }
                continue;
            }
            if ($ch === '#') {
                while ($i < $len && $sql[$i] !== "\n") {
                    $i++;
                }
                continue;
            }
            if ($ch === '/' && $next === '*') {
                $i += 2;
                while ($i + 1 < $len && !($sql[$i] === '*' && $sql[$i + 1] === '/')) {
                    $i++;
                }
                $i += 2;
                continue;
            }
            if ($ch === "'" || $ch === '"') {
                $q = $ch;
                $buf .= $ch;
                $i++;
                while ($i < $len) {
                    $c = $sql[$i];
                    $buf .= $c;
                    if ($c === '\\' && $i + 1 < $len) {
                        $i++;
                        $buf .= $sql[$i];
                    } elseif ($c === $q) {
                        if ($i + 1 < $len && $sql[$i + 1] === $q) {
                            $i++;
                            $buf .= $sql[$i];
                        } else {
                            break;
                        }
                    }
                    $i++;
                }
                $i++;
                continue;
            }
            if ($ch === ';') {
                $trimmed = trim($buf);
                if ($trimmed !== '') {
                    $stmts[] = $trimmed;
                }
                $buf = '';
                $i++;
                continue;
            }
            $buf .= $ch;
            $i++;
        }
        $tail = trim($buf);
        if ($tail !== '') {
            $stmts[] = $tail;
        }
        return $stmts;
    }

    public function query(array $params, array $scopes = []): array
    {
        $sql = trim((string) ($params['sql'] ?? ''));
        $stmts = $this->splitStatements($sql);
        if (count($stmts) !== 1) {
            throw new AgentBridgeException(400, count($stmts) === 0 ? 'sql_required' : 'multi_statement_denied', 'Exactly one read-only SQL statement is required.');
        }
        $execSql = $stmts[0];
        if (preg_match('/^([A-Za-z]+)\b/', $execSql, $m) !== 1) {
            throw new AgentBridgeException(400, 'invalid_sql', 'Unable to parse SQL verb.');
        }
        $verb = strtoupper($m[1]);
        if (!in_array($verb, ['SELECT', 'SHOW', 'DESCRIBE', 'DESC', 'EXPLAIN', 'WITH', 'PRAGMA'], true)) {
            throw new AgentBridgeException(403, 'sql_read_only', 'Only read-only queries are permitted on sql.query.');
        }
        if ($verb === 'WITH' && preg_match('/\b(INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|TRUNCATE|RENAME)\b/i', $execSql) === 1) {
            throw new AgentBridgeException(403, 'sql_read_only', 'Write CTE not allowed on sql.query.');
        }
        if (preg_match('/\bINTO\s+(OUTFILE|DUMPFILE)\b/i', $execSql) === 1) {
            throw new AgentBridgeException(403, 'sql_outfile_denied', 'INTO OUTFILE/DUMPFILE is forbidden.');
        }

        $pdo = $this->connect((string) ($params['db'] ?? 'default'));
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        $maxRows = max(1, min(5000, (int) ($params['max_rows'] ?? 200)));
        $maskSensitive = !in_array('sql_unmasked', $scopes, true);
        $startedTx = false;
        $t0 = microtime(true);

        try {
            if ($driver === 'mysql' && in_array($verb, ['SELECT', 'WITH'], true)) {
                $pdo->exec('SET TRANSACTION READ ONLY');
                $pdo->beginTransaction();
                $startedTx = true;
            }
            $stmt = $pdo->prepare($execSql);
            $stmt->execute(isset($params['params']) && is_array($params['params']) ? $params['params'] : []);
            $columns = [];
            for ($c = 0; $c < $stmt->columnCount(); $c++) {
                $meta = $stmt->getColumnMeta($c);
                $columns[] = is_array($meta) && isset($meta['name']) ? (string) $meta['name'] : ('col_' . $c);
            }
            $rows = [];
            $hasMore = false;
            while (($row = $stmt->fetch(PDO::FETCH_NUM)) !== false) {
                if (count($rows) >= $maxRows) {
                    $hasMore = true;
                    break;
                }
                $assoc = [];
                foreach ($columns as $idx => $col) {
                    $val = $row[$idx] ?? null;
                    $assoc[$col] = ($maskSensitive && preg_match(self::SENSITIVE_COL_REGEX, $col) === 1 && $val !== null && $val !== '') ? '[REDACTED]' : $val;
                }
                $rows[] = $assoc;
            }
            $stmt->closeCursor();
            if ($startedTx) {
                $pdo->rollBack();
            }
            return ['db' => (string) ($params['db'] ?? 'default'), 'columns' => $columns, 'row_count' => count($rows), 'has_more' => $hasMore, 'duration_ms' => round((microtime(true) - $t0) * 1000, 2), 'rows' => $rows];
        } catch (PDOException $e) {
            if ($startedTx) {
                try {
                    $pdo->rollBack();
                } catch (Throwable) {
                }
            }
            throw new AgentBridgeException(400, 'sql_error', AgentBridgeUtil::redactSecrets($e->getMessage()));
        }
    }

    public function execute(array $params, array $scopes): array
    {
        $stmts = $this->splitStatements(trim((string) ($params['sql'] ?? '')));
        if (count($stmts) !== 1) {
            throw new AgentBridgeException(400, count($stmts) === 0 ? 'sql_required' : 'multi_statement_denied', 'Use sql.import for multi-statement batches.');
        }
        $execSql = $stmts[0];
        if (preg_match('/^([A-Za-z]+)\b/', $execSql, $m) !== 1) {
            throw new AgentBridgeException(400, 'invalid_sql', 'Unable to parse SQL verb.');
        }
        $verb = strtoupper($m[1]);
        $ddl = ['CREATE', 'ALTER', 'DROP', 'TRUNCATE', 'RENAME'];
        $dml = ['INSERT', 'UPDATE', 'DELETE', 'REPLACE'];
        $dryRun = (bool) ($params['dry_run'] ?? false);

        if (in_array($verb, $ddl, true)) {
            if (!in_array('sql_ddl', $scopes, true)) {
                throw new AgentBridgeException(403, 'scope_denied', 'sql_ddl scope is required for DDL.');
            }
            if ($dryRun) {
                throw new AgentBridgeException(400, 'dry_run_unsupported_for_ddl', 'dry_run is not supported for DDL.');
            }
        } elseif (!in_array($verb, $dml, true)) {
            throw new AgentBridgeException(400, 'unsupported_execute_verb', 'Use sql.query for read queries.');
        }
        if (in_array($verb, ['UPDATE', 'DELETE'], true) && !($params['allow_unbounded'] ?? false) && preg_match('/\bWHERE\b/i', $execSql) !== 1) {
            throw new AgentBridgeException(400, 'where_required', $verb . ' without WHERE requires allow_unbounded: true.');
        }

        $pdo = $this->connect((string) ($params['db'] ?? 'default'));
        $t0 = microtime(true);
        $startedTx = false;
        try {
            if ($dryRun && in_array($verb, $dml, true)) {
                $pdo->beginTransaction();
                $startedTx = true;
            }
            $stmt = $pdo->prepare($execSql);
            $stmt->execute(isset($params['params']) && is_array($params['params']) ? $params['params'] : []);
            $affected = $stmt->rowCount();
            $lastId = (!$dryRun && $verb === 'INSERT') ? ($pdo->lastInsertId() ?: null) : null;
            if ($startedTx) {
                $pdo->rollBack();
            }
            return ['db' => (string) ($params['db'] ?? 'default'), 'verb' => $verb, 'dry_run' => $dryRun, 'affected_rows' => $affected, 'last_insert_id' => $lastId, 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)];
        } catch (PDOException $e) {
            if ($startedTx) {
                try {
                    $pdo->rollBack();
                } catch (Throwable) {
                }
            }
            throw new AgentBridgeException(400, 'sql_error', AgentBridgeUtil::redactSecrets($e->getMessage()));
        }
    }

    public function dump(array $params, array $scopes): array
    {
        $dbName = (string) ($params['db'] ?? 'default');
        $pdo = $this->connect($dbName);
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        $allTables = array_column($this->tables(['db' => $dbName])['tables'], 'table_name');
        $selected = isset($params['tables']) && is_array($params['tables']) && $params['tables'] !== []
            ? array_values(array_intersect($allTables, $params['tables']))
            : $allTables;
        $maskSensitive = !in_array('sql_unmasked', $scopes, true) && !in_array('sql_write', $scopes, true);
        $maxRowsPerTable = max(1, min(50000, (int) ($params['max_rows'] ?? 5000)));
        $q = $driver === 'sqlite' ? '"' : '`';

        $lines = ["-- AgentBridge SQL Dump ({$driver})", '-- Generated: ' . gmdate('c'), ''];
        $totalRows = 0;

        foreach ($selected as $table) {
            if (!preg_match(self::IDENT_REGEX, (string) $table)) {
                continue;
            }
            $desc = $this->describe(['db' => $dbName, 'table' => $table]);
            if (!empty($desc['create_sql'])) {
                $lines[] = "DROP TABLE IF EXISTS {$q}{$table}{$q};";
                $lines[] = rtrim((string) $desc['create_sql'], ';') . ';';
                $lines[] = '';
            }
            if ((bool) ($params['schema_only'] ?? false)) {
                continue;
            }
            $stmt = $pdo->query("SELECT * FROM {$q}{$table}{$q} LIMIT {$maxRowsPerTable}");
            if (!$stmt) {
                continue;
            }
            while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
                $cols = [];
                $vals = [];
                foreach ($row as $col => $val) {
                    $cols[] = $q . $col . $q;
                    if ($val === null) {
                        $vals[] = 'NULL';
                    } elseif ($maskSensitive && preg_match(self::SENSITIVE_COL_REGEX, (string) $col) === 1) {
                        $vals[] = "'[REDACTED]'";
                    } elseif (is_int($val) || is_float($val)) {
                        $vals[] = (string) $val;
                    } else {
                        $vals[] = $pdo->quote((string) $val);
                    }
                }
                $lines[] = "INSERT INTO {$q}{$table}{$q} (" . implode(', ', $cols) . ') VALUES (' . implode(', ', $vals) . ');';
                $totalRows++;
            }
            $lines[] = '';
        }

        $sqlDump = implode("\n", $lines) . "\n";
        $savedTo = null;
        if (!empty($params['save_to_vault'])) {
            AgentBridgeUtil::ensureDir($this->backupDir);
            $fileName = AgentBridgeUtil::generateId('dump_') . '.sql';
            AgentBridgeUtil::atomicWrite($this->backupDir . '/' . $fileName, $sqlDump);
            $savedTo = $fileName;
        }
        return [
            'db' => $dbName,
            'driver' => $driver,
            'tables' => $selected,
            'rows_dumped' => $totalRows,
            'bytes' => strlen($sqlDump),
            'saved_to' => $savedTo,
            'sql' => empty($params['save_to_vault']) ? $sqlDump : null,
        ];
    }

    public function import(array $params, array $scopes): array
    {
        $sql = (string) ($params['sql'] ?? '');
        $stmts = $this->splitStatements($sql);
        if ($stmts === []) {
            throw new AgentBridgeException(400, 'sql_required', 'No SQL statements found.');
        }
        $hasDdl = false;
        foreach ($stmts as $st) {
            if (preg_match('/^(CREATE|ALTER|DROP|TRUNCATE|RENAME)\b/i', $st) === 1) {
                $hasDdl = true;
            }
        }
        if ($hasDdl && !in_array('sql_ddl', $scopes, true)) {
            throw new AgentBridgeException(403, 'scope_denied', 'sql_ddl scope is required to import DDL statements.');
        }
        $pdo = $this->connect((string) ($params['db'] ?? 'default'));
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        $useTx = ($driver === 'sqlite' || !$hasDdl) && !$pdo->inTransaction();
        $t0 = microtime(true);
        $executed = 0;
        $affected = 0;

        try {
            if ($useTx) {
                $pdo->beginTransaction();
            }
            foreach ($stmts as $st) {
                $res = $pdo->exec($st);
                $executed++;
                if (is_int($res)) {
                    $affected += $res;
                }
            }
            if ($useTx && $pdo->inTransaction()) {
                $pdo->commit();
            }
            return ['executed' => $executed, 'affected_rows' => $affected, 'transactional' => $useTx, 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)];
        } catch (Throwable $e) {
            if ($useTx && $pdo->inTransaction()) {
                try {
                    $pdo->rollBack();
                } catch (Throwable) {
                }
            }
            throw new AgentBridgeException(400, 'sql_import_error', "Failed at statement #" . ($executed + 1) . ': ' . AgentBridgeUtil::redactSecrets($e->getMessage()));
        }
    }
}

/**
 * Cryptographically hash-chained, tamper-evident audit logger.
 */
final class AgentBridgeAudit
{
    private string $auditFile;

    public function __construct(string $runtimeDir)
    {
        $this->auditFile = rtrim(str_replace('\\', '/', $runtimeDir), '/') . '/audit.jsonl';
    }

    public function append(array $entry): void
    {
        AgentBridgeUtil::ensureDir(dirname($this->auditFile));
        $fp = @fopen($this->auditFile, 'c+b');
        if ($fp === false) {
            return;
        }
        flock($fp, LOCK_EX);
        $prevHash = str_repeat('0', 64);
        $size = (int) (fstat($fp)['size'] ?? 0);
        if ($size > 0) {
            $seek = max(0, $size - 4096);
            fseek($fp, $seek);
            $tail = trim((string) stream_get_contents($fp));
            $lines = $tail === '' ? [] : explode("\n", $tail);
            if ($lines !== []) {
                $last = json_decode((string) end($lines), true);
                if (is_array($last) && !empty($last['hash'])) {
                    $prevHash = (string) $last['hash'];
                }
            }
        }
        $record = $entry;
        $record['prev_hash'] = $prevHash;
        $record['hash'] = hash('sha256', $prevHash . "\n" . AgentBridgeUtil::jsonEncode($record));
        fseek($fp, 0, SEEK_END);
        fwrite($fp, AgentBridgeUtil::jsonEncode($record) . "\n");
        fflush($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
    }

    public function tail(int $limit = 100): array
    {
        if (!is_file($this->auditFile)) {
            return ['count' => 0, 'entries' => []];
        }
        $lines = @file($this->auditFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $slice = array_slice($lines, -max(1, min(500, $limit)));
        $out = [];
        foreach ($slice as $l) {
            $d = json_decode($l, true);
            $out[] = is_array($d) ? $d : ['raw' => $l];
        }
        return ['count' => count($out), 'entries' => $out];
    }

    public function verify(): array
    {
        if (!is_file($this->auditFile)) {
            return ['valid' => true, 'entries_checked' => 0, 'head_hash' => str_repeat('0', 64)];
        }
        $lines = @file($this->auditFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $expectedPrev = str_repeat('0', 64);
        $checked = 0;
        foreach ($lines as $idx => $line) {
            $entry = json_decode($line, true);
            if (!is_array($entry) || !isset($entry['prev_hash'], $entry['hash'])) {
                return ['valid' => false, 'broken_at_line' => $idx + 1, 'reason' => 'malformed_record', 'entries_checked' => $checked];
            }
            if (!hash_equals($expectedPrev, (string) $entry['prev_hash'])) {
                return ['valid' => false, 'broken_at_line' => $idx + 1, 'reason' => 'prev_hash_mismatch', 'entries_checked' => $checked];
            }
            $recordedHash = (string) $entry['hash'];
            unset($entry['hash']);
            $recomputed = hash('sha256', $expectedPrev . "\n" . AgentBridgeUtil::jsonEncode($entry));
            if (!hash_equals($recomputed, $recordedHash)) {
                return ['valid' => false, 'broken_at_line' => $idx + 1, 'reason' => 'hash_tampered', 'entries_checked' => $checked];
            }
            $expectedPrev = $recordedHash;
            $checked++;
        }
        return ['valid' => true, 'entries_checked' => $checked, 'head_hash' => $expectedPrev];
    }
}

final class AgentBridgeWebhooks
{
    private string $inboxFile;
    private string $watchStateFile;

    public function __construct(string $runtimeDir, private readonly AgentBridgeEnv $env)
    {
        $base = rtrim(str_replace('\\', '/', $runtimeDir), '/');
        $this->inboxFile = $base . '/webhooks/inbox.jsonl';
        $this->watchStateFile = $base . '/watch_state.json';
    }

    public function inbox(array $params): array
    {
        if (!is_file($this->inboxFile)) {
            return ['count' => 0, 'events' => []];
        }
        $limit = max(1, min(200, (int) ($params['limit'] ?? 50)));
        $onlyUnacked = (bool) ($params['only_unacked'] ?? false);
        $lines = @file($this->inboxFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $events = [];
        for ($i = count($lines) - 1; $i >= 0; $i--) {
            $item = json_decode($lines[$i], true);
            if (!is_array($item) || ($onlyUnacked && !empty($item['acked']))) {
                continue;
            }
            $events[] = $item;
            if (count($events) >= $limit) {
                break;
            }
        }
        return ['count' => count($events), 'events' => $events];
    }

    public function appendEvent(array $event): array
    {
        AgentBridgeUtil::ensureDir(dirname($this->inboxFile));
        $record = array_merge(['event_id' => AgentBridgeUtil::generateId('wh_'), 'source' => 'generic', 'event_type' => 'event', 'received_at' => gmdate('c'), 'acked' => false, 'summary' => '', 'payload' => []], $event);
        @file_put_contents($this->inboxFile, AgentBridgeUtil::jsonEncode($record) . "\n", FILE_APPEND | LOCK_EX);
        return $record;
    }

    public function ack(array $params): array
    {
        $ids = isset($params['event_ids']) && is_array($params['event_ids']) ? $params['event_ids'] : (isset($params['event_id']) ? [$params['event_id']] : []);
        if ($ids === [] || !is_file($this->inboxFile)) {
            return ['acked_count' => 0];
        }
        $idSet = array_flip(array_map('strval', $ids));
        $fp = @fopen($this->inboxFile, 'c+b');
        if ($fp === false) {
            return ['acked_count' => 0];
        }
        flock($fp, LOCK_EX);
        $lines = explode("\n", (string) stream_get_contents($fp));
        $out = [];
        $count = 0;
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $item = json_decode($line, true);
            if (is_array($item) && isset($item['event_id']) && isset($idSet[(string) $item['event_id']]) && empty($item['acked'])) {
                $item['acked'] = true;
                $item['acked_at'] = gmdate('c');
                $count++;
            }
            $out[] = AgentBridgeUtil::jsonEncode($item);
        }
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, $out === [] ? '' : implode("\n", $out) . "\n");
        fflush($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
        return ['acked_count' => $count];
    }

    public function sendOutbound(array $params): array
    {
        $url = trim((string) ($this->env->get('AGENT_HUB_OUTBOUND_WEBHOOK_URL', '') ?? ''));
        if ($url === '' || !preg_match('#^https?://#i', $url)) {
            throw new AgentBridgeException(503, 'outbound_webhook_not_configured', 'AGENT_HUB_OUTBOUND_WEBHOOK_URL is not configured.');
        }
        $eventType = (string) ($params['event_type'] ?? 'agentbridge.event');
        $body = AgentBridgeUtil::jsonEncode(['event_id' => AgentBridgeUtil::generateId('out_'), 'event_type' => $eventType, 'timestamp' => time(), 'payload' => $params['payload'] ?? []]);
        $secret = (string) ($this->env->get('AGENT_HUB_WEBHOOK_SECRET', '') ?? '');
        $ts = (string) time();
        $headers = ['Content-Type: application/json; charset=utf-8', 'X-Webhook-Timestamp: ' . $ts, 'X-Webhook-Event: ' . $eventType];
        if ($secret !== '') {
            $headers[] = 'X-Webhook-Signature: sha256=' . hash_hmac('sha256', $ts . '.' . $body, $secret);
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $headers, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10]);
        $resp = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($resp === false) {
            throw new AgentBridgeException(502, 'webhook_delivery_failed', 'Outbound webhook failed.');
        }
        return ['delivered' => $code >= 200 && $code < 300, 'http_status' => $code];
    }

    public function loadWatchState(): array
    {
        return is_file($this->watchStateFile) ? (json_decode((string) @file_get_contents($this->watchStateFile), true) ?: []) : [];
    }

    public function saveWatchState(array $state): void
    {
        AgentBridgeUtil::atomicWrite($this->watchStateFile, AgentBridgeUtil::jsonEncode($state));
    }
}

final class AgentBridgeKernel
{
    public const VERSION = '2.0.0';
    private const SAFE_ENV_KEYS = ['APP_NAME', 'APP_ENV', 'APP_DEBUG', 'APP_URL', 'APP_TIMEZONE', 'AGENT_HUB_ENABLED', 'AGENT_HUB_AUTH_MODE', 'AGENT_HUB_ROOT_PATH', 'AGENT_HUB_STEALTH_404', 'AGENT_HUB_SESSION_TTL', 'AGENT_HUB_SESSION_BIND_IP', 'AGENT_HUB_TOTP_MODE', 'AGENT_HUB_PERMISSIONS', 'AGENT_HUB_MAX_AUTH_FAILS', 'AGENT_HUB_BAN_SECONDS', 'AGENT_HUB_ALLOW_SELF_UPDATE', 'AGENT_HUB_GITHUB_REPO', 'AGENT_HUB_GITHUB_BRANCH', 'AGENT_HUB_GITHUB_AUTO_SYNC'];
    private const MUTATING_SCOPES = ['write', 'delete', 'sql_write', 'sql_ddl', 'exec'];
    private const ACTION_SCOPES = [
        'auth.whoami' => ['read'],
        'auth.rekey' => ['read'],
        'shell.capabilities' => ['read'],
        'shell.exec' => ['exec'],
        'php.run' => ['exec'],
        'php.lint' => ['read'],
        'fs.list' => ['read'],
        'fs.tree' => ['read'],
        'fs.stat' => ['read'],
        'fs.manifest' => ['read'],
        'fs.read' => ['read'],
        'fs.search' => ['read'],
        'fs.write' => ['write'],
        'fs.patch' => ['write'],
        'fs.mkdir' => ['write'],
        'fs.move' => ['write', 'delete'],
        'fs.copy' => ['write'],
        'fs.delete' => ['delete'],
        'fs.chmod' => ['write'],
        'fs.touch' => ['write'],
        'fs.upload_chunk' => ['write'],
        'fs.upload_commit' => ['write'],
        'fs.download_chunk' => ['read'],
        'fs.backups' => ['read'],
        'fs.rollback' => ['write'],
        'archive.list' => ['read'],
        'archive.zip' => ['write'],
        'archive.unzip' => ['write'],
        'deploy.batch' => ['write'],
        'deploy.releases' => ['read'],
        'deploy.rollback_release' => ['write'],
        'logs.discover' => ['logs'],
        'logs.tail' => ['logs'],
        'logs.clear' => ['logs', 'write'],
        'sql.connections' => ['sql_read'],
        'sql.tables' => ['sql_read'],
        'sql.describe' => ['sql_read'],
        'sql.query' => ['sql_read'],
        'sql.execute' => ['sql_write'],
        'sql.dump' => ['sql_read'],
        'sql.import' => ['sql_write'],
        'diag.health' => ['read'],
        'diag.phpinfo' => ['read'],
        'diag.env' => ['read'],
        'diag.openapi' => ['read'],
        'ops.opcache_reset' => ['ops'],
        'ops.maintenance' => ['ops'],
        'ops.http_probe' => ['ops'],
        'ops.audit_tail' => ['logs'],
        'ops.audit_verify' => ['logs'],
        'ops.watch_check' => ['ops'],
        'ops.github_sync' => ['ops', 'write'],
        'webhook.inbox' => ['webhooks'],
        'webhook.ack' => ['webhooks'],
        'webhook.send' => ['webhooks'],
    ];

    private string $bridgeDir;
    private string $vaultDir;
    private string $projectRoot;
    private string $runtimeDir;
    private AgentBridgeEnv $env;
    private AgentBridgeFs $fs;
    private AgentBridgeLogs $logs;
    private AgentBridgeSql $sql;
    private AgentBridgeWebhooks $webhooks;
    private AgentBridgeSshSessionManager $sshSessions;
    private AgentBridgeAudit $audit;
    /** @var list<string> */
    private array $permissions;
    private array $authContext = [];
    private array $currentScopes = [];

    public function __construct(array $options = [])
    {
        $this->bridgeDir = rtrim(str_replace('\\', '/', (string) ($options['bridge_dir'] ?? dirname(__DIR__))), '/');
        $this->vaultDir = rtrim(str_replace('\\', '/', (string) ($options['vault_dir'] ?? ($this->bridgeDir . '/_vault'))), '/');
        $this->runtimeDir = rtrim(str_replace('\\', '/', (string) ($options['runtime_dir'] ?? ($this->vaultDir . '/storage'))), '/');
        $envOverrides = isset($options['env_overrides']) && is_array($options['env_overrides']) ? $options['env_overrides'] : [];
        $envFile = isset($options['env_file']) ? (string) $options['env_file'] : null;

        // Provisional env load to read AGENT_HUB_ROOT_PATH
        $tmpEnv = new AgentBridgeEnv($this->vaultDir, dirname($this->bridgeDir), $envOverrides, $envFile);
        if (isset($options['project_root'])) {
            $root = (string) $options['project_root'];
        } else {
            $rootCfg = trim((string) ($tmpEnv->get('AGENT_HUB_ROOT_PATH', '..') ?? '..'));
            $isAbs = str_starts_with($rootCfg, '/') || preg_match('#^[A-Za-z]:[\\\\/]#', $rootCfg) === 1;
            $root = $isAbs ? $rootCfg : ($this->bridgeDir . '/' . $rootCfg);
        }
        $resolvedRoot = realpath($root);
        $this->projectRoot = rtrim(str_replace('\\', '/', $resolvedRoot !== false ? $resolvedRoot : $root), '/');
        $this->env = new AgentBridgeEnv($this->vaultDir, $this->projectRoot, $envOverrides, $envFile);

        foreach (['', '/nonces', '/ratelimit', '/backups', '/webhooks', '/challenges', '/sessions', '/uploads', '/releases'] as $sub) {
            AgentBridgeUtil::ensureDir($this->runtimeDir . $sub);
        }
        $ht = $this->vaultDir . '/.htaccess';
        if (!is_file($ht)) {
            @file_put_contents($ht, "Require all denied\nOptions -Indexes\n");
        }

        $this->permissions = array_map('strtolower', $this->env->getList('AGENT_HUB_PERMISSIONS', ['read', 'logs', 'sql_read', 'write', 'delete', 'sql_write', 'sql_ddl', 'exec', 'ops', 'webhooks']));
        $this->fs = new AgentBridgeFs($this->projectRoot, $this->bridgeDir, $this->vaultDir, $this->runtimeDir, $this->env);
        $this->logs = new AgentBridgeLogs($this->fs->rootReal(), $this->runtimeDir, $this->env, $this->fs);
        $pdoResolver = isset($options['pdo_resolver']) && is_callable($options['pdo_resolver']) ? $options['pdo_resolver'] : null;
        $this->sql = new AgentBridgeSql($this->projectRoot, $this->env, $this->fs, $this->runtimeDir . '/backups', $pdoResolver);
        $this->webhooks = new AgentBridgeWebhooks($this->runtimeDir, $this->env);
        $this->sshSessions = new AgentBridgeSshSessionManager($this->runtimeDir, $this->vaultDir);
        $this->audit = new AgentBridgeAudit($this->runtimeDir);
    }

    public static function handleHttpRequest(): never
    {
        if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'OPTIONS') {
            http_response_code(204);
            exit;
        }
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        $headers = AgentBridgeUtil::collectHeaders();
        $rawBody = (string) (file_get_contents('php://input', false, null, 0, 16 * 1024 * 1024) ?: '');
        $query = $_GET;
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        $route = trim((string) ($query['route'] ?? ''), '/');
        $actionHint = $route !== '' ? str_replace('/', '.', $route) : trim((string) ($query['action'] ?? ''));

        try {
            $kernel = new self();
            $result = $kernel->dispatch($method, $headers, $rawBody, $actionHint, $ip, $query);
            if (!empty($result['stealth_404'])) {
                AgentBridgeUtil::emitStealth404();
            }
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store');
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            http_response_code($result['status']);
            echo AgentBridgeUtil::jsonEncode($result['body']);
        } catch (Throwable) {
            header('Content-Type: application/json; charset=utf-8');
            http_response_code(500);
            echo AgentBridgeUtil::jsonEncode(['ok' => false, 'error' => 'internal_error', 'message' => 'Internal server error.']);
        }
        exit;
    }

    public static function handleWebhookHttpRequest(): never
    {
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        $headers = AgentBridgeUtil::collectHeaders();
        $rawBody = (string) (file_get_contents('php://input', false, null, 0, 1024 * 1024 + 1) ?: '');
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
        try {
            $kernel = new self();
            $result = $kernel->dispatchWebhook($method, $headers, $rawBody, $ip, $_GET);
            http_response_code($result['status']);
            echo AgentBridgeUtil::jsonEncode($result['body']);
        } catch (Throwable) {
            http_response_code(500);
            echo AgentBridgeUtil::jsonEncode(['ok' => false, 'error' => 'internal_error', 'message' => 'Webhook processing error.']);
        }
        exit;
    }

    public function dispatch(string $method, array $headers, string $rawBody, string $actionHint = '', string $ip = '127.0.0.1', array $query = [], ?int $nowOverride = null): array
    {
        $t0 = microtime(true);
        $now = $nowOverride ?? time();
        $requestId = AgentBridgeUtil::generateId('req_');
        $agentName = substr(trim(AgentBridgeUtil::header($headers, 'X-Agent-Name')), 0, 64);
        $action = trim($actionHint);
        $target = '';
        $this->authContext = [];
        $this->currentScopes = [];
        $encCtx = null;

        try {
            if (!$this->env->getBool('AGENT_HUB_ENABLED', false)) {
                throw new AgentBridgeException(503, 'hub_disabled', 'AgentBridge is disabled.');
            }
            $allowIps = $this->env->getList('AGENT_HUB_ALLOWED_IPS', []);
            if (!AgentBridgeUtil::ipMatchesAllowlist($ip, $allowIps)) {
                throw new AgentBridgeException(403, 'ip_not_allowed', 'Client IP is not allowlisted.');
            }
            $this->checkFail2Ban($ip, $now);

            $payload = [];
            if ($rawBody !== '') {
                $decoded = json_decode($rawBody, true);
                if (!is_array($decoded)) {
                    throw new AgentBridgeException(400, 'invalid_json', 'Request body must be valid JSON.');
                }
                $payload = $decoded;
            }

            // Pre-auth stealth knock token (header, body _knock, or query _knock)
            $knockToken = trim((string) ($this->env->get('AGENT_HUB_KNOCK_TOKEN', '') ?? ''));
            if ($knockToken !== '') {
                $provided = AgentBridgeUtil::header($headers, 'X-Agent-Knock');
                if ($provided === '' && isset($payload['_knock']) && is_string($payload['_knock'])) {
                    $provided = trim($payload['_knock']);
                }
                if ($provided === '' && isset($query['_knock']) && is_string($query['_knock'])) {
                    $provided = trim($query['_knock']);
                }
                if ($provided === '' || !hash_equals($knockToken, $provided)) {
                    $this->recordAuthFailure($ip, $now);
                    if ($this->env->getBool('AGENT_HUB_STEALTH_404', true)) {
                        return [
                            'status' => 404,
                            'stealth_404' => true,
                            'body' => ['ok' => false, 'error' => 'not_found', 'message' => 'Not Found'],
                        ];
                    }
                    throw new AgentBridgeException(403, 'knock_denied', 'Invalid or missing knock token.');
                }
            }

            $authKeys = AgentBridgeSshKeys::loadAuthorizedKeys($this->vaultDir, $this->env);
            $outerAction = $action !== '' ? $action : (isset($payload['action']) && is_string($payload['action']) ? trim($payload['action']) : '');

            // SSH+ v2 handshake
            if (in_array($outerAction, ['auth.challenge', 'auth.open'], true)) {
                if (strtoupper($method) !== 'POST') {
                    throw new AgentBridgeException(405, 'method_not_allowed', 'SSH+ v2 handshake requires POST.');
                }
                $hsParams = isset($payload['params']) && is_array($payload['params']) ? $payload['params'] : $payload;
                unset($hsParams['action'], $hsParams['params'], $hsParams['_knock']);
                try {
                    $data = $outerAction === 'auth.challenge'
                        ? $this->sshSessions->issueChallenge($hsParams, $authKeys, $ip, $now)
                        : $this->sshSessions->openSession($hsParams, $authKeys, $this->permissions, $this->env, $ip, $now);
                } catch (AgentBridgeException $e) {
                    if ($e->httpStatus === 401) {
                        $this->recordAuthFailure($ip, $now);
                    }
                    throw $e;
                }
                $this->audit->append(['request_id' => $requestId, 'time' => gmdate('c', $now), 'ip' => $ip, 'agent' => $agentName ?: 'ssh+v2', 'action' => $outerAction, 'target' => (string) ($hsParams['key_id'] ?? ''), 'ok' => true, 'status' => 200, 'error_code' => '', 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)]);
                return ['status' => 200, 'body' => ['ok' => true, 'request_id' => $requestId, 'action' => $outerAction, 'data' => $data]];
            }

            // SSH+ v2 encrypted + compressed + dual-signed packet
            if (($payload['ssh_plus'] ?? '') !== 'v2') {
                $this->recordAuthFailure($ip, $now);
                throw new AgentBridgeException(401, 'ssh_plus_v2_required', 'This server requires an encrypted SSH+ v2 session.');
            }
            if (strtoupper($method) !== 'POST') {
                throw new AgentBridgeException(405, 'method_not_allowed', 'SSH+ v2 packets require POST.');
            }
            try {
                $unwrapped = $this->sshSessions->unwrapPacket($payload, $authKeys, $this->env, $ip, $now);
            } catch (AgentBridgeException $e) {
                if ($e->httpStatus === 401) {
                    $this->recordAuthFailure($ip, $now);
                }
                throw $e;
            }

            $encCtx = [
                'session_id' => $unwrapped['session_id'],
                'seq' => $unwrapped['seq'],
                'c2s_key' => $unwrapped['c2s_key'],
                's2c_key' => $unwrapped['s2c_key'],
            ];
            $inner = $unwrapped['payload'];
            $action = isset($inner['action']) && is_string($inner['action']) ? trim($inner['action']) : '';
            $params = isset($inner['params']) && is_array($inner['params']) ? $inner['params'] : $inner;
            $totpFromPayload = isset($inner['totp']) && is_string($inner['totp']) ? trim($inner['totp']) : '';
            unset($params['action'], $params['params'], $params['totp']);

            $effectiveScopes = $unwrapped['scopes'];
            $this->currentScopes = $effectiveScopes;
            $keyEntry = $unwrapped['key_entry'];
            $this->fs->setJail((string) ($unwrapped['jail'] ?? ''));

            $this->authContext = [
                'protocol' => 'ssh_plus_v2',
                'authenticated_via' => 'ssh_plus_v2',
                'key_fingerprint' => (string) ($keyEntry['fingerprint'] ?? ''),
                'host_key_fingerprint' => (string) ($unwrapped['host_key_fingerprint'] ?? ''),
                'key_comment' => (string) ($keyEntry['comment'] ?? ''),
                'session_id' => $unwrapped['session_id'],
                'seq' => $unwrapped['seq'],
                'jail' => (string) ($unwrapped['jail'] ?? ''),
                'effective_scopes' => $effectiveScopes,
                'ip' => $ip,
            ];
            if ($agentName === '' && !empty($keyEntry['comment'])) {
                $agentName = substr((string) $keyEntry['comment'], 0, 64);
            }

            if ($action === 'auth.close') {
                $this->sshSessions->closeSession($encCtx['session_id']);
                $this->audit->append(['request_id' => $requestId, 'time' => gmdate('c', $now), 'ip' => $ip, 'agent' => $agentName, 'key_fp' => $this->authContext['key_fingerprint'], 'action' => 'auth.close', 'target' => $encCtx['session_id'], 'ok' => true, 'status' => 200, 'error_code' => '', 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)]);
                return ['status' => 200, 'body' => AgentBridgeSshSessionManager::wrapResponse($encCtx['session_id'], $encCtx['seq'], $encCtx['s2c_key'], 200, ['ok' => true, 'request_id' => $requestId, 'action' => 'auth.close', 'data' => ['closed' => true]])];
            }

            if ($action === 'auth.rekey') {
                $data = $this->sshSessions->rekeySession($encCtx['session_id'], $encCtx['seq'], $encCtx['c2s_key'], $encCtx['s2c_key'], (string) ($params['client_nonce'] ?? ''));
                $this->audit->append(['request_id' => $requestId, 'time' => gmdate('c', $now), 'ip' => $ip, 'agent' => $agentName, 'key_fp' => $this->authContext['key_fingerprint'], 'action' => 'auth.rekey', 'target' => '', 'ok' => true, 'status' => 200, 'error_code' => '', 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)]);
                return ['status' => 200, 'body' => AgentBridgeSshSessionManager::wrapResponse($encCtx['session_id'], $encCtx['seq'], $encCtx['s2c_key'], 200, ['ok' => true, 'request_id' => $requestId, 'action' => 'auth.rekey', 'data' => $data])];
            }

            // Rate limit
            $reqLimit = $this->env->getInt('AGENT_HUB_RATE_LIMIT', 240, 20, 4000);
            if ($this->isRateLimited('req_' . $ip, $reqLimit, 60, $now)) {
                throw new AgentBridgeException(429, 'rate_limited', 'Rate limit exceeded.');
            }

            foreach (['path', 'table', 'from', 'backup_id', 'release_id', 'db', 'url'] as $tk) {
                if (isset($params[$tk]) && is_string($params[$tk]) && $params[$tk] !== '') {
                    $target = substr($params[$tk], 0, 180);
                    break;
                }
            }

            // Scope check
            $requiredScopes = self::ACTION_SCOPES[$action] ?? null;
            if ($requiredScopes === null) {
                throw new AgentBridgeException(404, 'unknown_action', 'Unknown action: ' . $action);
            }
            foreach ($requiredScopes as $scope) {
                if (!in_array($scope, $effectiveScopes, true)) {
                    throw new AgentBridgeException(403, 'scope_denied', 'Missing required scope: ' . $scope);
                }
            }

            // Optional RFC 6238 TOTP 2FA step-up
            $totpSecret = trim((string) ($this->env->get('AGENT_HUB_TOTP_SECRET', '') ?? ''));
            $totpMode = strtolower(trim((string) ($this->env->get('AGENT_HUB_TOTP_MODE', 'mutations') ?? 'mutations')));
            $keyReqTotp = strtolower((string) ($keyEntry['options']['totp'] ?? '')) === 'required';
            $isMutating = array_intersect($requiredScopes, self::MUTATING_SCOPES) !== [];
            if ($totpSecret !== '' && ($keyReqTotp || $totpMode === 'always' || ($totpMode === 'mutations' && $isMutating))) {
                $totpCode = $totpFromPayload !== '' ? $totpFromPayload : AgentBridgeUtil::header($headers, 'X-Agent-Totp');
                if ($totpCode === '') {
                    throw new AgentBridgeException(401, 'totp_required', 'A 6-digit TOTP code is required for this action.');
                }
                if (!AgentBridgeTotp::verifyAndConsume($totpSecret, $totpCode, (string) $this->authContext['key_fingerprint'], $this->runtimeDir, $now)) {
                    $this->recordAuthFailure($ip, $now);
                    throw new AgentBridgeException(401, 'invalid_totp', 'Invalid TOTP verification code.');
                }
            }

            $data = $this->executeAction($action, $params);
            $this->audit->append(['request_id' => $requestId, 'time' => gmdate('c', $now), 'ip' => $ip, 'agent' => $agentName, 'key_fp' => $this->authContext['key_fingerprint'], 'action' => $action, 'target' => $target, 'ok' => true, 'status' => 200, 'error_code' => '', 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)]);
            return ['status' => 200, 'body' => AgentBridgeSshSessionManager::wrapResponse($encCtx['session_id'], $encCtx['seq'], $encCtx['s2c_key'], 200, ['ok' => true, 'request_id' => $requestId, 'action' => $action, 'data' => $data])];
        } catch (AgentBridgeException $e) {
            $this->audit->append(['request_id' => $requestId, 'time' => gmdate('c', $now), 'ip' => $ip, 'agent' => $agentName, 'key_fp' => $this->authContext['key_fingerprint'] ?? null, 'action' => $action, 'target' => $target, 'ok' => false, 'status' => $e->httpStatus, 'error_code' => $e->errorCode, 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)]);
            $body = ['ok' => false, 'request_id' => $requestId, 'error' => $e->errorCode, 'message' => $e->getMessage()];
            if ($e->details !== []) {
                $body['details'] = $e->details;
            }
            if ($encCtx !== null) {
                return ['status' => 200, 'body' => AgentBridgeSshSessionManager::wrapResponse($encCtx['session_id'], $encCtx['seq'], $encCtx['s2c_key'], $e->httpStatus, $body)];
            }
            return ['status' => $e->httpStatus, 'body' => $body];
        } catch (Throwable $e) {
            $this->audit->append(['request_id' => $requestId, 'time' => gmdate('c', $now), 'ip' => $ip, 'agent' => $agentName, 'key_fp' => $this->authContext['key_fingerprint'] ?? null, 'action' => $action, 'target' => $target, 'ok' => false, 'status' => 500, 'error_code' => 'internal_error', 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)]);
            $body = ['ok' => false, 'request_id' => $requestId, 'error' => 'internal_error', 'message' => AgentBridgeUtil::redactSecrets($e->getMessage())];
            if ($encCtx !== null) {
                return ['status' => 200, 'body' => AgentBridgeSshSessionManager::wrapResponse($encCtx['session_id'], $encCtx['seq'], $encCtx['s2c_key'], 500, $body)];
            }
            return ['status' => 500, 'body' => $body];
        }
    }

    private function executeAction(string $action, array $params): array
    {
        return match ($action) {
            'auth.whoami' => $this->authContext,
            'shell.capabilities' => AgentBridgeShell::capabilities($this->fs),
            'shell.exec' => AgentBridgeShell::execCommand($params, $this->fs),
            'php.run' => AgentBridgeShell::runPhp($params, $this->fs),
            'php.lint' => $this->phpLint($params),
            'fs.list' => $this->fs->listDir($params),
            'fs.tree' => $this->fs->tree($params),
            'fs.stat' => $this->fs->stat($params),
            'fs.manifest' => $this->fs->manifest($params),
            'fs.read' => $this->fs->read($params),
            'fs.search' => $this->fs->search($params),
            'fs.write' => $this->fs->write($params),
            'fs.patch' => $this->fs->patch($params),
            'fs.mkdir' => $this->fs->mkdir($params),
            'fs.move' => $this->fs->move($params),
            'fs.copy' => $this->fs->copy($params),
            'fs.delete' => $this->fs->delete($params),
            'fs.chmod' => $this->fs->chmod($params),
            'fs.touch' => $this->fs->touch($params),
            'fs.upload_chunk' => $this->fs->uploadChunk($params),
            'fs.upload_commit' => $this->fs->uploadCommit($params),
            'fs.download_chunk' => $this->fs->downloadChunk($params),
            'fs.backups' => $this->fs->listBackups($params),
            'fs.rollback' => $this->fs->rollback($params),
            'archive.list' => $this->archiveList($params),
            'archive.zip' => $this->archiveZip($params),
            'archive.unzip' => $this->archiveUnzip($params),
            'deploy.batch' => $this->fs->deployBatch($params, $this->currentScopes),
            'deploy.releases' => $this->fs->listReleases($params),
            'deploy.rollback_release' => $this->fs->rollbackRelease($params),
            'logs.discover' => $this->logs->discover(),
            'logs.tail' => $this->logs->tail($params),
            'logs.clear' => $this->logs->clear($params),
            'sql.connections' => $this->sql->listConnections(),
            'sql.tables' => $this->sql->tables($params),
            'sql.describe' => $this->sql->describe($params),
            'sql.query' => $this->sql->query($params, $this->currentScopes),
            'sql.execute' => $this->sql->execute($params, $this->currentScopes),
            'sql.dump' => $this->sql->dump($params, $this->currentScopes),
            'sql.import' => $this->sql->import($params, $this->currentScopes),
            'diag.health' => $this->diagHealth(),
            'diag.phpinfo' => $this->diagPhpInfo(),
            'diag.env' => $this->diagEnv(),
            'diag.openapi' => $this->diagOpenApi(),
            'ops.opcache_reset' => $this->opcacheReset($params),
            'ops.maintenance' => $this->opsMaintenance($params),
            'ops.http_probe' => $this->opsHttpProbe($params),
            'ops.audit_tail' => $this->audit->tail((int) ($params['lines'] ?? 100)),
            'ops.audit_verify' => $this->audit->verify(),
            'ops.watch_check' => $this->watchCheck(),
            'ops.github_sync' => $this->githubSync($params),
            'webhook.inbox' => $this->webhooks->inbox($params),
            'webhook.ack' => $this->webhooks->ack($params),
            'webhook.send' => $this->webhooks->sendOutbound($params),
            default => throw new AgentBridgeException(404, 'unknown_action', 'Unknown action: ' . $action),
        };
    }

    private function phpLint(array $params): array
    {
        if (isset($params['code']) && is_string($params['code'])) {
            $code = $params['code'];
            AgentBridgeUtil::validatePhpSyntax($code);
            return ['valid' => true, 'bytes' => strlen($code)];
        }
        $resolved = $this->fs->resolvePath((string) ($params['path'] ?? ''));
        if (!is_file($resolved['abs'])) {
            throw new AgentBridgeException(404, 'file_not_found', 'File not found.');
        }
        $code = (string) @file_get_contents($resolved['abs']);
        AgentBridgeUtil::validatePhpSyntax($code);
        return ['valid' => true, 'path' => $resolved['rel'], 'bytes' => strlen($code)];
    }

    private function archiveList(array $params): array
    {
        $resolved = $this->fs->resolvePath((string) ($params['path'] ?? ''));
        $entries = AgentBridgeZip::listEntries($resolved['abs']);
        return ['path' => $resolved['rel'], 'count' => count($entries), 'entries' => $entries];
    }

    private function archiveZip(array $params): array
    {
        $out = $this->fs->resolvePath((string) ($params['output'] ?? ''), true);
        if ($out['rel'] === '') {
            throw new AgentBridgeException(400, 'output_required', 'output zip path is required.');
        }
        $paths = isset($params['paths']) && is_array($params['paths']) ? $params['paths'] : [];
        if ($paths === []) {
            throw new AgentBridgeException(400, 'paths_required', 'paths array is required.');
        }
        $sources = [];
        foreach ($paths as $p) {
            $r = $this->fs->resolvePath((string) $p);
            if (file_exists($r['abs'])) {
                $sources[] = $r;
            }
        }
        if ($sources === []) {
            throw new AgentBridgeException(404, 'no_sources', 'None of the specified paths exist.');
        }
        $res = AgentBridgeZip::create($out['abs'], $sources);
        return array_merge(['output' => $out['rel']], $res);
    }

    private function archiveUnzip(array $params): array
    {
        $zip = $this->fs->resolvePath((string) ($params['path'] ?? ''));
        $dest = (string) ($params['destination'] ?? '');
        $res = AgentBridgeZip::extract($zip['abs'], $dest, $this->fs, (bool) ($params['validate_php'] ?? true));
        if (!empty($params['delete_after']) && in_array('delete', $this->currentScopes, true)) {
            @unlink($zip['abs']);
            $res['archive_deleted'] = true;
        }
        return $res;
    }

    private function opsMaintenance(array $params): array
    {
        $state = strtolower(trim((string) ($params['state'] ?? 'status')));
        $file = $this->fs->rootReal() . '/.maintenance';
        if ($state === 'on') {
            $msg = (string) ($params['message'] ?? 'Site is under brief scheduled maintenance. Back shortly.');
            AgentBridgeUtil::atomicWrite($file, AgentBridgeUtil::jsonEncode(['enabled_at' => gmdate('c'), 'message' => $msg]) . "\n");
            return ['maintenance' => true, 'file' => '.maintenance'];
        }
        if ($state === 'off') {
            $removed = is_file($file) ? @unlink($file) : false;
            return ['maintenance' => false, 'removed' => $removed];
        }
        return ['maintenance' => is_file($file)];
    }

    private function opsHttpProbe(array $params): array
    {
        $url = trim((string) ($params['url'] ?? ''));
        $parts = parse_url($url);
        if (!is_array($parts) || !in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true) || empty($parts['host'])) {
            throw new AgentBridgeException(400, 'invalid_url', 'Valid http(s) URL is required.');
        }
        $targetHost = strtolower((string) $parts['host']);
        $serverHost = strtolower((string) preg_replace('/:\d+$/', '', (string) ($_SERVER['HTTP_HOST'] ?? '')));
        $allowHosts = array_map('strtolower', $this->env->getList('AGENT_HUB_PROBE_HOSTS', []));
        $allowed = array_unique(array_filter(array_merge([$serverHost, 'localhost', '127.0.0.1'], $allowHosts)));
        if (!in_array($targetHost, $allowed, true)) {
            throw new AgentBridgeException(403, 'probe_host_denied', 'HTTP probe restricted to server host or AGENT_HUB_PROBE_HOSTS.');
        }
        $method = strtoupper((string) ($params['method'] ?? 'GET'));
        $t0 = microtime(true);
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_TIMEOUT => max(1, min(30, (int) ($params['timeout'] ?? 10))),
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => (bool) ($params['verify_ssl'] ?? true),
        ]);
        if (isset($params['headers']) && is_array($params['headers'])) {
            curl_setopt($ch, CURLOPT_HTTPHEADER, $params['headers']);
        }
        $raw = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $hdrSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($raw === false) {
            return ['ok' => false, 'url' => $url, 'error' => $err, 'duration_ms' => round((microtime(true) - $t0) * 1000, 2)];
        }
        $body = substr($raw, $hdrSize);
        return [
            'ok' => $code >= 200 && $code < 400,
            'url' => $url,
            'status' => $code,
            'headers' => substr($raw, 0, $hdrSize),
            'body_bytes' => strlen($body),
            'body_preview' => AgentBridgeUtil::redactSecrets(substr($body, 0, 4096)),
            'duration_ms' => round((microtime(true) - $t0) * 1000, 2),
        ];
    }

    private function diagHealth(): array
    {
        $exts = ['openssl', 'curl', 'mbstring', 'pdo_mysql', 'pdo_sqlite', 'zip', 'zlib', 'sodium', 'json', 'tokenizer', 'fileinfo'];
        $loaded = [];
        foreach ($exts as $ext) {
            $loaded[$ext] = extension_loaded($ext);
        }
        $opcache = null;
        if (function_exists('opcache_get_status')) {
            $st = @opcache_get_status(false);
            if (is_array($st)) {
                $opcache = ['enabled' => (bool) ($st['opcache_enabled'] ?? false), 'scripts_cached' => $st['opcache_statistics']['num_cached_scripts'] ?? null];
            }
        }
        $conns = $this->sql->listConnections();
        return [
            'product' => 'AgentBridge',
            'version' => self::VERSION,
            'protocol' => 'ssh_plus_v2',
            'php_version' => PHP_VERSION,
            'sapi' => PHP_SAPI,
            'os' => PHP_OS_FAMILY,
            'project_root' => $this->fs->rootReal(),
            'server_time_utc' => gmdate('c'),
            'memory_limit' => (string) ini_get('memory_limit'),
            'disk_free_bytes' => ($df = @disk_free_space($this->fs->rootReal())) !== false ? (int) $df : null,
            'extensions' => $loaded,
            'zip_engine' => class_exists('ZipArchive') ? 'ZipArchive' : 'pure-php',
            'opcache' => $opcache,
            'shell' => AgentBridgeShell::capabilities($this->fs),
            'auth' => $this->authContext,
            'authorized_keys_count' => count(AgentBridgeSshKeys::loadAuthorizedKeys($this->vaultDir, $this->env)),
            'totp_enabled' => trim((string) ($this->env->get('AGENT_HUB_TOTP_SECRET', '') ?? '')) !== '',
            'stealth_404' => $this->env->getBool('AGENT_HUB_STEALTH_404', true),
            'database_connections' => $conns['connections'],
        ];
    }

    private function diagPhpInfo(): array
    {
        $directives = ['upload_max_filesize', 'post_max_size', 'max_execution_time', 'max_input_time', 'memory_limit', 'default_charset', 'date.timezone', 'open_basedir', 'disable_functions', 'allow_url_fopen', 'display_errors', 'log_errors', 'error_log'];
        $ini = [];
        foreach ($directives as $d) {
            $ini[$d] = (string) ini_get($d);
        }
        return ['php_version' => PHP_VERSION, 'zend_version' => zend_version(), 'sapi' => PHP_SAPI, 'ini' => $ini, 'loaded_extensions' => get_loaded_extensions()];
    }

    private function diagEnv(): array
    {
        $out = [];
        foreach ($this->env->allFileKeys() as $k => $v) {
            $out[] = ['key' => $k, 'is_set' => $v !== '', 'value' => in_array(strtoupper($k), self::SAFE_ENV_KEYS, true) ? $v : '[REDACTED]'];
        }
        usort($out, static fn(array $a, array $b): int => strcmp($a['key'], $b['key']));
        return ['source' => basename((string) ($this->env->loadedFile() ?? 'none')), 'count' => count($out), 'keys' => $out];
    }

    private function diagOpenApi(): array
    {
        $actions = array_keys(self::ACTION_SCOPES);
        sort($actions);
        return ['openapi' => '3.1.0', 'info' => ['title' => 'AgentBridge SSH+ v2 API', 'version' => self::VERSION], 'actions' => $actions];
    }

    private function opcacheReset(array $params): array
    {
        if (!function_exists('opcache_reset')) {
            return ['supported' => false, 'reset' => false];
        }
        if (isset($params['paths']) && is_array($params['paths'])) {
            $inv = [];
            foreach ($params['paths'] as $p) {
                $r = $this->fs->resolvePath((string) $p);
                $inv[$r['rel']] = function_exists('opcache_invalidate') ? @opcache_invalidate($r['abs'], true) : false;
            }
            return ['supported' => true, 'invalidated' => $inv];
        }
        return ['supported' => true, 'reset' => @opcache_reset()];
    }

    private function watchCheck(): array
    {
        $state = $this->webhooks->loadWatchState();
        $discovered = $this->logs->discover();
        $alerts = [];
        foreach ($discovered['logs'] as $log) {
            $path = (string) $log['path'];
            if ($path === '@audit') {
                continue;
            }
            $prev = isset($state[$path]) ? (int) $state[$path] : (int) $log['size'];
            try {
                $res = $this->logs->tail(['path' => $path, 'since_offset' => $prev, 'lines' => 50, 'regex' => '/\b(Fatal error|Parse error|Uncaught\b|PDOException)/i']);
                $state[$path] = $res['next_offset'];
                if ($res['line_count'] > 0) {
                    $alerts[] = ['path' => $path, 'count' => $res['line_count'], 'samples' => array_slice($res['lines'], -10)];
                }
            } catch (Throwable) {
            }
        }
        $this->webhooks->saveWatchState($state);
        return ['checked_logs' => count($discovered['logs']), 'alerts_found' => count($alerts), 'alerts' => $alerts];
    }

    private function githubSync(array $params): array
    {
        $repo = trim((string) ($params['repo'] ?? $this->env->get('AGENT_HUB_GITHUB_REPO', '') ?? ''));
        $ref = trim((string) ($params['ref'] ?? $this->env->get('AGENT_HUB_GITHUB_BRANCH', 'main') ?? 'main'));
        $token = trim((string) ($this->env->get('AGENT_HUB_GITHUB_TOKEN', '') ?? ''));
        if (!preg_match('#^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$#', $repo)) {
            throw new AgentBridgeException(503, 'github_repo_not_configured', 'AGENT_HUB_GITHUB_REPO (owner/repo) is required.');
        }
        $paths = isset($params['paths']) && is_array($params['paths']) ? $params['paths'] : [];
        $updated = [];
        $errors = [];
        foreach ($paths as $rawPath) {
            $rel = AgentBridgeUtil::normalizeRelPath((string) $rawPath);
            $url = 'https://api.github.com/repos/' . $repo . '/contents/' . implode('/', array_map('rawurlencode', explode('/', $rel))) . '?ref=' . rawurlencode($ref);
            $ch = curl_init($url);
            $hdrs = ['Accept: application/vnd.github.raw', 'User-Agent: AgentBridge/2.0'];
            if ($token !== '') {
                $hdrs[] = 'Authorization: Bearer ' . $token;
            }
            curl_setopt_array($ch, [CURLOPT_HTTPHEADER => $hdrs, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20]);
            $body = curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);
            if ($body === false || $code < 200 || $code >= 300) {
                $errors[] = ['path' => $rel, 'http_status' => $code];
                continue;
            }
            $updated[] = $this->fs->write(['path' => $rel, 'content' => base64_encode($body), 'encoding' => 'base64', 'validate_php' => true, 'backup' => true]);
        }
        return ['repo' => $repo, 'ref' => $ref, 'updated' => $updated, 'errors' => $errors];
    }

    public function dispatchWebhook(string $method, array $headers, string $rawBody, string $ip = '127.0.0.1', array $query = [], ?int $nowOverride = null): array
    {
        $now = $nowOverride ?? time();
        $requestId = AgentBridgeUtil::generateId('whreq_');
        try {
            if (!$this->env->getBool('AGENT_HUB_ENABLED', false)) {
                throw new AgentBridgeException(503, 'hub_disabled', 'AgentBridge is disabled.');
            }
            $secret = (string) ($this->env->get('AGENT_HUB_WEBHOOK_SECRET', '') ?? '');
            if (strlen($secret) < 24 || AgentBridgeUtil::isPlaceholderSecret($secret)) {
                throw new AgentBridgeException(503, 'webhook_secret_not_configured', 'AGENT_HUB_WEBHOOK_SECRET is not configured.');
            }
            if (strtolower((string) ($query['action'] ?? '')) === 'watch_check') {
                $provided = AgentBridgeUtil::header($headers, 'X-Webhook-Secret');
                if ($provided === '' || !hash_equals($secret, $provided)) {
                    throw new AgentBridgeException(401, 'unauthorized', 'Invalid webhook secret.');
                }
                return ['status' => 200, 'body' => ['ok' => true, 'request_id' => $requestId, 'data' => $this->watchCheck()]];
            }
            if (strtoupper($method) !== 'POST') {
                throw new AgentBridgeException(405, 'method_not_allowed', 'Webhook requires POST.');
            }
            $ghSig = AgentBridgeUtil::header($headers, 'X-Hub-Signature-256');
            $genSig = AgentBridgeUtil::header($headers, 'X-Webhook-Signature');
            $source = 'generic';
            $eventType = AgentBridgeUtil::header($headers, 'X-Webhook-Event') ?: 'event';
            if ($ghSig !== '') {
                if (!hash_equals('sha256=' . hash_hmac('sha256', $rawBody, $secret), strtolower($ghSig))) {
                    throw new AgentBridgeException(401, 'invalid_signature', 'Invalid GitHub signature.');
                }
                $source = 'github';
                $eventType = AgentBridgeUtil::header($headers, 'X-GitHub-Event') ?: 'push';
            } elseif ($genSig !== '') {
                $genTs = AgentBridgeUtil::header($headers, 'X-Webhook-Timestamp');
                $clean = strtolower(str_starts_with(strtolower($genSig), 'sha256=') ? substr($genSig, 7) : $genSig);
                $expected = $genTs !== '' ? hash_hmac('sha256', $genTs . '.' . $rawBody, $secret) : hash_hmac('sha256', $rawBody, $secret);
                if (!hash_equals($expected, $clean)) {
                    throw new AgentBridgeException(401, 'invalid_signature', 'Invalid webhook signature.');
                }
            } else {
                throw new AgentBridgeException(401, 'signature_required', 'Missing webhook signature.');
            }
            $payload = $rawBody !== '' ? (json_decode($rawBody, true) ?: []) : [];
            $stored = $this->webhooks->appendEvent(['source' => $source, 'event_type' => $eventType, 'payload' => $payload]);
            $this->audit->append(['request_id' => $requestId, 'time' => gmdate('c', $now), 'ip' => $ip, 'agent' => $source, 'action' => 'webhook.receive', 'target' => $eventType, 'ok' => true, 'status' => 200, 'error_code' => '', 'duration_ms' => 0]);
            return ['status' => 200, 'body' => ['ok' => true, 'request_id' => $requestId, 'event_id' => $stored['event_id'], 'source' => $source, 'event_type' => $eventType]];
        } catch (AgentBridgeException $e) {
            return ['status' => $e->httpStatus, 'body' => ['ok' => false, 'request_id' => $requestId, 'error' => $e->errorCode, 'message' => $e->getMessage()]];
        }
    }

    private function checkFail2Ban(string $ip, int $now): void
    {
        $file = $this->runtimeDir . '/ratelimit/ban_' . hash('sha256', $ip) . '.json';
        if (!is_file($file)) {
            return;
        }
        $data = json_decode((string) @file_get_contents($file), true);
        if (is_array($data) && (int) ($data['banned_until'] ?? 0) > $now) {
            throw new AgentBridgeException(429, 'ip_banned', 'IP temporarily banned due to repeated auth failures.', ['retry_after_seconds' => (int) $data['banned_until'] - $now]);
        }
    }

    private function recordAuthFailure(string $ip, int $now): void
    {
        $maxFails = $this->env->getInt('AGENT_HUB_MAX_AUTH_FAILS', 5, 2, 50);
        $baseBan = $this->env->getInt('AGENT_HUB_BAN_SECONDS', 1800, 60, 86400);
        $file = $this->runtimeDir . '/ratelimit/ban_' . hash('sha256', $ip) . '.json';
        $fp = @fopen($file, 'c+b');
        if ($fp === false) {
            return;
        }
        flock($fp, LOCK_EX);
        $data = json_decode((string) stream_get_contents($fp), true) ?: [];
        $cutoff = $now - 600;
        $fails = array_values(array_filter(array_map('intval', (array) ($data['fails'] ?? [])), static fn(int $t): bool => $t >= $cutoff));
        $fails[] = $now;
        $banCount = (int) ($data['ban_count'] ?? 0);
        $bannedUntil = (int) ($data['banned_until'] ?? 0);
        if (count($fails) >= $maxFails) {
            $banCount++;
            $bannedUntil = $now + min(86400, $baseBan * (1 << min(6, $banCount - 1)));
            $fails = [];
        }
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, AgentBridgeUtil::jsonEncode(['fails' => $fails, 'ban_count' => $banCount, 'banned_until' => $bannedUntil]));
        fflush($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
    }

    private function isRateLimited(string $key, int $limit, int $windowSeconds, int $now): bool
    {
        $file = $this->runtimeDir . '/ratelimit/' . hash('sha256', $key) . '.json';
        $fp = @fopen($file, 'c+b');
        if ($fp === false) {
            return false;
        }
        flock($fp, LOCK_EX);
        $raw = (string) stream_get_contents($fp);
        $tsList = $raw !== '' ? (json_decode($raw, true) ?: []) : [];
        $cutoff = $now - $windowSeconds;
        $kept = array_values(array_filter(array_map('intval', is_array($tsList) ? $tsList : []), static fn(int $t): bool => $t >= $cutoff));
        $limited = count($kept) >= $limit;
        if (!$limited) {
            $kept[] = $now;
        }
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, AgentBridgeUtil::jsonEncode($kept));
        fflush($fp);
        flock($fp, LOCK_UN);
        fclose($fp);
        return $limited;
    }
}
