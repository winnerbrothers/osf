<?php
/**
 * OSF (Orbital State Function) for PHP 8.1+ — one file, no Composer packages needed.
 *
 * Copyright (c) 2026 Winner Brothers Group. All rights reserved.
 * Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
 * PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
 * Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
 * requires a separate commercial license. See LICENSE-COMMERCIAL.md.
 * https://github.com/winnerbrothers/osf
 *
 *   require 'osf.php';
 *   $key = osf_new_key();                         // keep it secret
 *   $box = osf_encrypt($key, 'hello');            // osf_decrypt($key, $box) === 'hello'
 *   $tok = osf_sign($key, 'pay 100');             // osf_verify($key, 'pay 100', $tok) === true
 *
 * Needs ext-openssl (AES-256-GCM); OSF\Link also needs ext-sodium. Spec: spec/OSF.md
 */

declare(strict_types=1);

namespace OSF {

const LABEL = 'OSF';
const MAX_T = 9007199254740991;

class OsfException extends \RuntimeException {}
final class InvalidKey extends OsfException {}
/** Data failed authentication, was altered, expired or replayed. The message is meant for logs. */
final class Rejected extends OsfException {}
final class AlreadyEnrolled extends OsfException {}
final class ServerNotAuthentic extends OsfException {}

function now_ms(): int { return (int) floor(microtime(true) * 1000); }
function mono_ms(): float { return hrtime(true) / 1e6; }
function b64u(string $b): string { return rtrim(strtr(base64_encode($b), '+/', '-_'), '='); }

function unb64u(string $s): string
{
    if (!preg_match('/^[A-Za-z0-9_-]*$/D', $s)) throw new Rejected('malformed');
    $b = base64_decode(strtr($s, '-_', '+/'), true);
    if ($b === false || b64u($b) !== $s) throw new Rejected('malformed');
    return $b;
}

function parse_t(string $s): int
{
    if (!preg_match('/^(0|[1-9][0-9]{0,15})$/D', $s) || (int) $s > MAX_T) throw new Rejected('malformed');
    return (int) $s;
}

function hm(string $key, string $msg): string { return hash_hmac('sha256', $msg, $key, true); }

function gcm_seal(string $k, string $iv, string $data, string $aad): string
{
    $tag = '';
    $c = openssl_encrypt($data, 'aes-256-gcm', $k, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
    if ($c === false) throw new OsfException('AES-256-GCM unavailable');
    return $c . $tag;
}

function gcm_open(string $k, string $iv, string $ct, string $aad): ?string
{
    if (strlen($ct) < 16) return null;
    $p = openssl_decrypt(substr($ct, 0, -16), 'aes-256-gcm', $k, OPENSSL_RAW_DATA, $iv, substr($ct, -16), $aad);
    return $p === false ? null : $p;
}

/** (a + b * dt) mod 2^64 on 8-byte big-endian strings; PHP integers would overflow into floats. */
function rotate(string $a, string $b, int $dt): string
{
    $A = array_reverse(array_values(unpack('n4', $a)));
    $B = array_reverse(array_values(unpack('n4', $b)));
    $D = array_reverse(array_values(unpack('n4', pack('J', $dt))));   // two's complement = mod 2^64
    $carry = 0;
    $out = [];
    for ($i = 0; $i < 4; $i++) {
        $s = $carry + $A[$i];
        for ($j = 0; $j <= $i; $j++) $s += $B[$j] * $D[$i - $j];
        $out[$i] = $s & 0xffff;
        $carry = $s >> 16;
    }
    return pack('n4', $out[3], $out[2], $out[1], $out[0]);
}

/** A shared secret key. The text form `osfk_...` is the secret: store it like a password. */
final class Key
{
    /** @internal Meeting::freeze() encrypts what it serializes; otherwise a key must not end up in a session file or a log */
    public static bool $freezing = false;
    private ?array $planet = null;

    private function __construct(public readonly int $t0, private readonly string $seed) {}

    public static function new(): self { return new self(now_ms(), random_bytes(32)); }

    /** @internal */
    public static function raw(int $t0, string $seed): self { return new self($t0, $seed); }

    public static function parse(#[\SensitiveParameter] string $text): self
    {
        try {
            $raw = str_starts_with($text, 'osfk_') ? unb64u(substr($text, 5)) : '';
        } catch (Rejected) {
            $raw = '';
        }
        if (strlen($raw) !== 40) throw new InvalidKey('not an osfk_ key');
        $t0 = unpack('J', $raw)[1];
        if ($t0 < 0 || $t0 > MAX_T) throw new InvalidKey('not an osfk_ key');
        return new self($t0, substr($raw, 8));
    }

    public static function of(#[\SensitiveParameter] self|string $k): self { return $k instanceof self ? $k : self::parse($k); }
    public function text(): string { return 'osfk_' . b64u(pack('J', $this->t0) . $this->seed); }
    public function mac(string $msg): string { return hm($this->seed, $msg); }
    /** Safe to show or log. */
    public function fingerprint(): string { return substr(bin2hex($this->mac(LABEL . '|fingerprint')), 0, 16); }

    /** @return array{0:string,1:string,2:string,3:string,4:string} lon, lat, az, wh, wv (8 bytes each) */
    public function planet(string $dev = ''): array
    {
        if ($dev === '' && $this->planet) return $this->planet;
        $a = $this->mac(LABEL . "|planet|position|{$this->t0}|{$dev}");
        $r = $this->mac(LABEL . "|planet|rotation|{$this->t0}|{$dev}");
        $odd = fn(string $s) => substr($s, 0, 7) . chr(ord($s[7]) | 1);
        $p = [substr($a, 0, 8), substr($a, 8, 8), substr($a, 16, 8), $odd(substr($r, 0, 8)), $odd(substr($r, 8, 8))];
        if ($dev === '') $this->planet = $p;
        return $p;
    }

    public function state(int $t): string
    {
        [$lon, $lat, $az, $wh, $wv] = $this->planet();
        $dt = $t - $this->t0;
        return LABEL . "|state|{$t}|" . bin2hex(rotate($lon, $wh, $dt)) . '|' . bin2hex(rotate($lat, $wv, $dt)) . '|' . bin2hex($az);
    }

    public function stateKey(int $t): string { return $this->mac($this->state($t)); }
    public function __debugInfo(): array { return ['fingerprint' => $this->fingerprint()]; }
    public function __serialize(): array { return self::$freezing ? get_object_vars($this) : throw new OsfException('use $key->text()'); }
}

/** @throws \InvalidArgumentException on fields that would make the message ambiguous */
function tag(#[\SensitiveParameter] Key|string $key, int $t, string $nonce, string $domain = 'auth', string $aad = ''): string
{
    if (!preg_match('/^[a-z0-9_-]{1,32}$/D', $domain) || !preg_match('/^[A-Za-z0-9_-]{0,128}$/D', $nonce) || $t < 0 || $t > MAX_T) {
        throw new \InvalidArgumentException('bad domain, nonce or time');
    }
    return bin2hex(hm(Key::of($key)->stateKey($t), LABEL . "|tag|{$domain}|{$t}|{$nonce}|{$aad}"));
}

function verify_tag(#[\SensitiveParameter] Key|string $key, int $t, string $nonce, mixed $candidate, string $domain = 'auth', string $aad = ''): bool
{
    try {
        return is_string($candidate) && hash_equals(tag($key, $t, $nonce, $domain, $aad), $candidate);
    } catch (\InvalidArgumentException) {
        return false;
    }
}

function sign(#[\SensitiveParameter] Key|string $key, string $data, string $purpose = 'data', ?int $now = null): string
{
    $t = $now ?? now_ms();
    $n = bin2hex(random_bytes(16));
    return "osfs.{$t}.{$n}." . tag($key, $t, $n, $purpose, hash('sha256', $data));
}

function verify(#[\SensitiveParameter] Key|string $key, string $data, mixed $token, string $purpose = 'data', ?int $maxAgeMs = null, ?int $now = null): bool
{
    if ($token instanceof \Stringable) $token = (string) $token;
    $p = is_string($token) ? explode('.', $token) : [];
    if (count($p) !== 4 || $p[0] !== 'osfs') return false;
    try {
        $t = parse_t($p[1]);
    } catch (Rejected) {
        return false;
    }
    if ($maxAgeMs !== null) {
        $age = ($now ?? now_ms()) - $t;
        if ($age < -1000 || $age > $maxAgeMs) return false;
    }
    return verify_tag($key, $t, $p[2], $p[3], $purpose, hash('sha256', $data));
}

/** AES-256-GCM. The result is ASCII and safe for a TEXT column, JSON or a URL. */
function encrypt(#[\SensitiveParameter] Key|string $key, #[\SensitiveParameter] string $data, string $aad = ''): string
{
    $t = now_ms();
    $salt = random_bytes(16);
    $iv = random_bytes(12);
    $head = "osfe.{$t}." . b64u($salt);
    $ek = hm(Key::of($key)->stateKey($t), LABEL . '|enc|' . bin2hex($salt));
    return $head . '.' . b64u($iv . gcm_seal($ek, $iv, $data, $head . '|' . $aad));
}

/** @throws Rejected if anything was changed or the key is wrong */
function decrypt(#[\SensitiveParameter] Key|string $key, string $box, string $aad = ''): string
{
    $p = explode('.', $box);
    if (count($p) !== 4 || $p[0] !== 'osfe') throw new Rejected('malformed');
    [$t, $salt, $raw] = [parse_t($p[1]), unb64u($p[2]), unb64u($p[3])];
    if (strlen($salt) !== 16 || strlen($raw) < 28) throw new Rejected('malformed');
    $ek = hm(Key::of($key)->stateKey($t), LABEL . '|enc|' . bin2hex($salt));
    return gcm_open($ek, substr($raw, 0, 12), substr($raw, 12), "osfe.{$p[1]}.{$p[2]}|{$aad}")
        ?? throw new Rejected('wrong key or altered data');
}

const FILE_MAGIC = "OSFFILE\n";
const FILE_CHUNK = 65536;

/** @param resource $f */
function read_full($f, int $n): string
{
    $s = '';
    while (strlen($s) < $n && !feof($f)) {
        $b = fread($f, $n - strlen($s));
        if ($b === false) throw new OsfException('read error');
        $s .= $b;
    }
    return $s;
}

function file_transform(#[\SensitiveParameter] Key|string $key, string $src, string $dst, bool $enc): void
{
    $in = @fopen($src, 'rb') ?: throw new OsfException("cannot read {$src}");
    $tmp = tempnam(dirname($dst), '.osf-');
    $out = fopen($tmp, 'wb');
    $ok = false;
    try {
        if ($enc) {
            $head = FILE_MAGIC . pack('J', now_ms()) . random_bytes(16);
            write_full($out, $head);
        } else {
            $head = read_full($in, 32);
            if (strlen($head) !== 32 || !str_starts_with($head, FILE_MAGIC)) throw new Rejected('not an OSF file');
        }
        $t = unpack('J', $head, 8)[1];
        if ($t < 0 || $t > MAX_T) throw new Rejected('not an OSF file');
        $ek = hm(Key::of($key)->stateKey($t), LABEL . '|file|' . bin2hex(substr($head, 16)));
        $n = $enc ? FILE_CHUNK : FILE_CHUNK + 16;
        $cur = read_full($in, $n);
        for ($i = 0; ; $i++) {
            $next = strlen($cur) === $n ? read_full($in, $n) : '';
            $iv = "\0\0\0" . pack('J', $i) . ($next === '' ? "\1" : "\0");
            $res = $enc ? gcm_seal($ek, $iv, $cur, $head) : gcm_open($ek, $iv, $cur, $head);
            if ($res === null) throw new Rejected('wrong key, altered or truncated file');
            write_full($out, $res);
            if ($next === '') break;
            $cur = $next;
        }
        $ok = fflush($out) && fsync($out);               // on the disk: the caller may delete the source next
    } finally {
        fclose($in);
        $ok = fclose($out) && $ok && @rename($tmp, $dst);
        if (!$ok) @unlink($tmp);
    }
    if (!$ok) throw new OsfException("cannot write {$dst}");
}

/** @param resource $f */
function write_full($f, string $s): void
{
    if (fwrite($f, $s) !== strlen($s)) throw new OsfException('write error (disk full?)');
}

const PBKDF2_ROUNDS = 600000;

function lock_key(#[\SensitiveParameter] Key|string $key, #[\SensitiveParameter] string $password): string
{
    $salt = random_bytes(16);
    $iv = random_bytes(12);
    $head = 'osfl.' . PBKDF2_ROUNDS . '.' . b64u($salt);
    $wk = hash_pbkdf2('sha256', $password, $salt, PBKDF2_ROUNDS, 32, true);
    return $head . '.' . b64u($iv . gcm_seal($wk, $iv, Key::of($key)->text(), $head));
}

function unlock_key(string $locked, #[\SensitiveParameter] string $password): string
{
    $p = explode('.', $locked);
    if (count($p) !== 4 || $p[0] !== 'osfl' || $p[1] !== (string) PBKDF2_ROUNDS) throw new Rejected('malformed');
    [$salt, $raw] = [unb64u($p[2]), unb64u($p[3])];
    if (strlen($salt) !== 16 || strlen($raw) < 28) throw new Rejected('malformed');
    $wk = hash_pbkdf2('sha256', $password, $salt, PBKDF2_ROUNDS, 32, true);
    return gcm_open($wk, substr($raw, 0, 12), substr($raw, 12), "osfl.{$p[1]}.{$p[2]}")
        ?? throw new Rejected('wrong password or altered data');
}

// ---------------------------------------------------------------------------
// Storage: any PDO database (SQLite, MySQL/MariaDB, PostgreSQL) or a directory
// ---------------------------------------------------------------------------

interface Store
{
    public function put(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): void;
    /** Insert only if absent; false if it already exists. Must be atomic. */
    public function add(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): bool;
    public function get(string $kind, string $id): ?string;
    /** Read and delete; exactly one caller may win. */
    public function take(string $kind, string $id): ?string;
    public function delete(string $kind, string $id): bool;
    public function deleteGroup(string $kind, string $grp): int;
    public function purge(): int;
}

final class PdoStore implements Store
{
    public function __construct(private readonly \PDO $db, private readonly string $table = 'osf_store')
    {
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,62}$/D', $table)) throw new \InvalidArgumentException('bad table name');
        $db->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $db->exec("CREATE TABLE IF NOT EXISTS {$table} (kind VARCHAR(16) NOT NULL, id VARCHAR(191) NOT NULL,"
            . " grp VARCHAR(191) NOT NULL, val TEXT NOT NULL, exp BIGINT NOT NULL, PRIMARY KEY (kind, id))");
    }

    private function run(string $sql, array $a): \PDOStatement
    {
        $s = $this->db->prepare(str_replace('{t}', $this->table, $sql));
        $s->execute($a);
        return $s;
    }

    public function put(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): void
    {
        // One statement: between a DELETE and an INSERT somebody else could add an entry of the same name.
        $tail = $this->db->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'mysql'
            ? ' ON DUPLICATE KEY UPDATE grp=VALUES(grp), val=VALUES(val), exp=VALUES(exp)'
            : ' ON CONFLICT (kind,id) DO UPDATE SET grp=excluded.grp, val=excluded.val, exp=excluded.exp';
        $this->run('INSERT INTO {t} (kind,id,grp,val,exp) VALUES (?,?,?,?,?)' . $tail, [$kind, $id, $grp, $val, $ttlMs === null ? 0 : now_ms() + $ttlMs]);
    }

    public function add(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): bool
    {
        $this->run('DELETE FROM {t} WHERE kind=? AND id=? AND exp>0 AND exp<=?', [$kind, $id, now_ms()]);
        // MySQL has no ON CONFLICT; PostgreSQL would abort a surrounding transaction on an error.
        $tail = $this->db->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'mysql' ? '' : ' ON CONFLICT DO NOTHING';
        try {
            return $this->run('INSERT INTO {t} (kind,id,grp,val,exp) VALUES (?,?,?,?,?)' . $tail,
                [$kind, $id, $grp, $val, $ttlMs === null ? 0 : now_ms() + $ttlMs])->rowCount() === 1;
        } catch (\PDOException $e) {
            if (str_starts_with((string) $e->getCode(), '23')) return false;    // unique constraint
            throw $e;
        }
    }

    public function get(string $kind, string $id): ?string
    {
        $v = $this->run('SELECT val FROM {t} WHERE kind=? AND id=? AND (exp=0 OR exp>?)', [$kind, $id, now_ms()])->fetchColumn();
        return $v === false ? null : (string) $v;
    }

    public function take(string $kind, string $id): ?string
    {
        $v = $this->get($kind, $id);
        return $v !== null && $this->delete($kind, $id) ? $v : null;
    }

    public function delete(string $kind, string $id): bool
    {
        return $this->run('DELETE FROM {t} WHERE kind=? AND id=?', [$kind, $id])->rowCount() === 1;
    }

    public function deleteGroup(string $kind, string $grp): int
    {
        return $this->run('DELETE FROM {t} WHERE kind=? AND grp=?', [$kind, $grp])->rowCount();
    }

    public function purge(): int { return $this->run('DELETE FROM {t} WHERE exp>0 AND exp<=?', [now_ms()])->rowCount(); }
}

/** One small file per entry; needs no database. Keep the directory outside the web root. */
final class FileStore implements Store
{
    public function __construct(private readonly string $dir)
    {
        if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) throw new OsfException("cannot create {$dir}");
        if (DIRECTORY_SEPARATOR === '/' && fileperms($dir) & 02) throw new OsfException("everybody can write to {$dir}");       // and so make sessions
    }

    private function path(string $kind, string $id): string { return "{$this->dir}/{$kind}-" . hash('sha256', $id); }

    private function read(string $file): ?array
    {
        $s = @file_get_contents($file);
        $d = $s === false ? null : json_decode($s, true);
        return is_array($d) && array_is_list($d) && count($d) === 3 && is_int($d[0]) && is_string($d[1]) && is_string($d[2]) ? $d : null;
    }

    private function load(string $file): ?array { $d = $this->read($file); return $d === null || $this->over($d) ? null : $d; }

    /** Only an entry that could be read is known to be over: a read error must not delete anything. */
    private function over(?array $d): bool { return $d !== null && $d[0] !== 0 && $d[0] <= now_ms(); }

    /**
     * Files of this store only: an application may keep others in the same directory.
     * @return string[] glob() would take [, * and ? in the directory's own name as a pattern
     */
    private function files(string $prefix): array
    {
        $mine = fn(string $n) => str_starts_with($n, $prefix) && preg_match('/^(?:tmp-[0-9a-f]{24}|.+-[0-9a-f]{64})$/Ds', $n) === 1;
        return array_map(fn(string $n) => "{$this->dir}/{$n}", array_filter(@scandir($this->dir) ?: [], $mine));
    }

    private function temp(string $val, ?int $ttlMs, string $grp): string
    {
        $tmp = "{$this->dir}/tmp-" . bin2hex(random_bytes(12));
        $s = json_encode([$ttlMs === null ? 0 : now_ms() + $ttlMs, $grp, $val], JSON_THROW_ON_ERROR);
        if (file_put_contents($tmp, $s) !== strlen($s)) throw new OsfException('write error');
        chmod($tmp, 0600);
        return $tmp;
    }

    public function put(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): void
    {
        $tmp = $this->temp($val, $ttlMs, $grp);
        for ($i = 0; !@rename($tmp, $this->path($kind, $id)); $i++) {
            if ($i === 20) { @unlink($tmp); throw new OsfException('write error'); }
            usleep(10_000);                          // Windows: another request is reading the file
        }
    }

    public function add(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): bool
    {
        $f = $this->path($kind, $id);
        if (is_file($f)) {
            $old = "{$this->dir}/tmp-" . bin2hex(random_bytes(12));
            if (!$this->over($this->read($f))) return false;
            if (@rename($f, $old)) {
                $live = !$this->over($this->read($old));      // somebody else has renewed it meanwhile
                if ($live) @link($old, $f);
                unlink($old);
                if ($live) return false;
            }
        }
        $tmp = $this->temp($val, $ttlMs, $grp);
        $ok = @link($tmp, $f);                       // atomic: fails if the name exists
        unlink($tmp);
        return $ok;
    }

    public function get(string $kind, string $id): ?string { return $this->load($this->path($kind, $id))[2] ?? null; }

    public function take(string $kind, string $id): ?string
    {
        $mine = "{$this->dir}/tmp-" . bin2hex(random_bytes(12));
        if (!@rename($this->path($kind, $id), $mine)) return null;   // atomic: one winner
        $d = $this->load($mine);
        unlink($mine);
        return $d[2] ?? null;
    }

    public function delete(string $kind, string $id): bool { return @unlink($this->path($kind, $id)); }

    public function deleteGroup(string $kind, string $grp): int
    {
        $n = 0;
        foreach ($this->files("{$kind}-") as $f) {
            if (($this->load($f)[1] ?? null) === $grp && @unlink($f)) $n++;
        }
        return $n;
    }

    public function purge(): int
    {
        if (random_int(1, 50) !== 1) return 0;       // scanning a directory is slow; do it now and then
        $n = 0;
        foreach ($this->files('') as $f) {
            if (!is_file($f)) continue;
            if ((preg_match('/^tmp-[0-9a-f]{24}$/D', basename($f)) === 1 ? @filemtime($f) < time() - 3600 : $this->over($this->read($f))) && @unlink($f)) $n++;
        }
        return $n;
    }
}

// ---------------------------------------------------------------------------
// Passwordless mutual login (spec section 8)
// ---------------------------------------------------------------------------

/** A time in milliseconds. */
function span(int $ms): int { return $ms >= 0 && $ms <= MAX_T ? $ms : throw new \InvalidArgumentException('a time has 0 to 2^53-1 milliseconds'); }
function uid(string $user): string { return hash('sha256', $user); }
function is_nonce(mixed $s): bool { return is_string($s) && preg_match('/^[0-9a-f]{64}$/D', $s) === 1; }

final class LoginServer
{
    private const CHALLENGE_TTL_MS = 60000;
    private readonly Key $m;

    /** $master encrypts user keys at rest. Keep it out of the database, e.g. in an environment variable.
     *  $site is the address users connect to, e.g. 'https://example.com'. Set it: without it, a site that relays messages
     *  between a user and this server in real time can take over the login. Do not take it from the Host header. */
    public function __construct(
        #[\SensitiveParameter] Key|string $master, private readonly Store $store,
        private readonly int $deltaMs = 5000, private readonly int $sessionTtlMs = 43200000,
        private readonly string $site = '',
    ) { $this->m = Key::of($master); span($deltaMs); span($sessionTtlMs); }

    /** Create a user. Returns the key; deliver it once over a protected channel (HTTPS). */
    public function enroll(string $user, #[\SensitiveParameter] Key|string|null $key = null): string
    {
        if (!$this->isName($user)) throw new \InvalidArgumentException("a user name has 1 to 128 characters without '|' and line breaks");
        $text = Key::of($key ?? Key::new())->text();
        if (!$this->store->add('user', uid($user), encrypt($this->m, $text, 'user|' . $user))) throw new AlreadyEnrolled($user);
        return $text;
    }

    /** A name both kinds of login accept. */
    private function isName(mixed $s): bool { return is_string($s) && preg_match('/^[^|\n]{1,128}$/Du', $s) === 1 && $s !== $this->site; }

    public function isEnrolled(string $user): bool { return $this->store->get('user', uid($user)) !== null; }

    /** Give an existing user a new key in one step and end all sessions. Returns the new key.
     *  Ask for a login with the old key first; a session alone should not be enough. */
    public function replaceKey(string $user, #[\SensitiveParameter] Key|string|null $key = null): string
    {
        $text = Key::of($key ?? Key::new())->text();
        if (!$this->isEnrolled($user)) throw new \InvalidArgumentException('no such user');
        $this->store->put('user', uid($user), encrypt($this->m, $text, 'user|' . $user));
        $this->logoutEverywhere($user);
        return $text;
    }

    public function remove(string $user): void
    {
        $this->store->delete('user', uid($user));
        $this->logoutEverywhere($user);
    }

    private function userKey(string $user, ?string $rec = null): ?Key
    {
        $rec ??= $this->store->get('user', uid($user));
        return $rec === null ? null : Key::parse(decrypt($this->m, $rec, 'user|' . $user));
    }

    /**
     * Our side of a meeting (spec section 10) with this user, whose browser calls Meeting.request(key, user, site, act).
     * When it is ready(), call session() for a login, or holds() before carrying out another act.
     * Names nobody has are refused like a wrong key. Between two requests keep it with hold() and resume().
     * @param string[] $acts
     */
    public function meet(mixed $user, array $acts = ['login'], ?int $idleMs = 60000, ?int $deltaMs = null, int $activeMs = 3600000): Meeting
    {
        if ($this->site === '') throw new OsfException('LoginServer needs $site: it is the name of this server in a meeting');
        if (!$this->isName($user)) throw new Rejected('malformed');
        $rec = $this->store->get('user', uid($user));
        $key = $rec === null ? Key::raw(0, $this->m->mac('dummy|' . $user)) : $this->userKey($user, $rec);
        $m = Meeting::accept($key, $this->site, $user, $acts, $idleMs, $deltaMs ?? $this->deltaMs, $activeMs);
        $m->note = [$user, $rec];
        return $m;
    }

    /** Keep a meeting until the next request of the browser. Returns its number. */
    public function hold(Meeting $m, int $ttlMs = 30000): string
    {
        $this->store->purge();
        $id = bin2hex(random_bytes(16));
        $this->store->put('meet', $id, $m->freeze($this->m), $ttlMs);
        return $id;
    }

    /** The meeting with this number. Works once: hold() it again after the next step. */
    public function resume(mixed $id): Meeting
    {
        $s = is_string($id) && preg_match('/^[0-9a-f]{32}$/D', $id) ? $this->store->take('meet', $id) : null;
        return Meeting::thaw($this->m, $s ?? throw new Rejected('the planets are gone'));
    }

    /** The planets of this meeting have met and are alive, and the user's key has not been replaced since. */
    public function holds(Meeting $m): bool
    {
        return $m->ready() && $m->alive() && $m->note[1] !== null && $this->store->get('user', uid($m->note[0])) === $m->note[1];
    }

    /** Session token for the user of a meeting with the act "login", or null. */
    public function session(Meeting $m): ?string
    {
        if ($m->act() !== 'login' || !$this->holds($m)) return null;
        $token = bin2hex(random_bytes(32));                      // only its hash is stored
        $this->store->put('session', uid($token), json_encode($m->note[0], JSON_THROW_ON_ERROR), $this->sessionTtlMs, uid($m->note[0]));    // ASCII, whatever the character set of the table
        if (!$this->holds($m)) { $this->logout($token); return null; }     // key replaced or user removed meanwhile
        return $token;
    }

    /** @return array{id:string,nonce:string,time:int,proof:string} */
    public function challenge(mixed $user, mixed $clientNonce): array
    {
        if (!is_string($user) || preg_match('/^.{1,256}$/Dsu', $user) !== 1 || !is_nonce($clientNonce)) throw new Rejected('malformed');
        $this->store->purge();
        $key = $this->userKey($user) ?? Key::raw(0, $this->m->mac('dummy|' . $user));
        [$id, $sn, $ts] = [bin2hex(random_bytes(16)), bin2hex(random_bytes(32)), now_ms()];
        $this->store->put('chal', $id, json_encode([$user, $clientNonce, $sn, $ts], JSON_THROW_ON_ERROR), self::CHALLENGE_TTL_MS);
        return ['id' => $id, 'nonce' => $sn, 'time' => $ts, 'proof' => tag($key, $ts, $sn, 'login-s', uid($user) . "|{$id}|{$clientNonce}|{$this->site}")];
    }

    /** Check the client's answer. Returns a session token or null. */
    public function login(mixed $answer): ?string
    {
        if (!is_array($answer) || !is_string($answer['id'] ?? null) || !is_int($answer['time'] ?? null)) return null;
        $rec = $this->store->take('chal', $answer['id']);        // single use, consumed even on failure
        if ($rec === null) return null;
        [$user, $cn, $sn, $ts] = json_decode($rec, true);
        $enrolled = $this->store->get('user', uid($user));
        $key = $enrolled === null ? null : $this->userKey($user, $enrolled);
        $age = now_ms() - $answer['time'];
        if ($key === null || $answer['time'] < $ts || $age < -1000 || $age > $this->deltaMs) return null;
        if (!verify_tag($key, $answer['time'], $cn, $answer['tag'] ?? null, 'login-c', uid($user) . "|{$answer['id']}|{$sn}|{$this->site}")) return null;
        $token = bin2hex(random_bytes(32));                      // only its hash is stored
        $this->store->put('session', uid($token), json_encode($user, JSON_THROW_ON_ERROR), $this->sessionTtlMs, uid($user));
        if ($this->store->get('user', uid($user)) !== $enrolled) {   // key replaced or user removed meanwhile
            $this->logout($token);
            return null;
        }
        return $token;
    }

    public function whoami(mixed $token): ?string
    {
        $user = is_nonce($token) ? json_decode($this->store->get('session', uid($token)) ?? 'null') : null;
        return is_string($user) ? $user : null;
    }

    public function logout(mixed $token): bool { return is_nonce($token) && $this->store->delete('session', uid($token)); }
    public function logoutEverywhere(string $user): int { return $this->store->deleteGroup('session', uid($user)); }
}

/** For PHP programs that log in to another server. Browsers use js/osf.js. */
final class LoginClient
{
    private readonly Key $k;
    private ?string $cn = null;

    /** $site is the address this program is connected to (scheme and host). Never take it from the server's answer. */
    public function __construct(private readonly string $user, #[\SensitiveParameter] Key|string $key, private readonly string $site = '') { $this->k = Key::of($key); }

    public function start(): array { return ['user' => $this->user, 'nonce' => $this->cn = bin2hex(random_bytes(32))]; }

    /** Verifies the server first; only then produces our own proof. */
    public function answer(array $hello): array
    {
        $cn = $this->cn ?? throw new OsfException('call start() first');
        $this->cn = null;
        if (!is_int($hello['time'] ?? null) || !is_string($hello['id'] ?? null) || !is_nonce($hello['nonce'] ?? null)) {
            throw new ServerNotAuthentic('malformed server answer');
        }
        $u = uid($this->user);
        if (!verify_tag($this->k, $hello['time'], $hello['nonce'], $hello['proof'] ?? null, 'login-s', "{$u}|{$hello['id']}|{$cn}|{$this->site}")) {
            throw new ServerNotAuthentic('server proof is wrong or made for another site');
        }
        return ['id' => $hello['id'], 'time' => $hello['time'], 'tag' => tag($this->k, $hello['time'], $cn, 'login-c', "{$u}|{$hello['id']}|{$hello['nonce']}|{$this->site}")];
    }
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

/** Sorted keys, no spaces; amounts must be integers or strings. For a transaction that arrives as JSON use json_decode($s) without
 *  `true`: an array cannot tell {} from [] and {"0":1} from [1]. */
function canonical_tx(array|\stdClass $tx): string
{
    $norm = function (mixed $v, int $depth = 0) use (&$norm): mixed {
        if ($depth > 500) throw new \InvalidArgumentException('data is nested too deeply');
        $in = fn(mixed $x) => $norm($x, $depth + 1);
        if (is_float($v)) throw new \InvalidArgumentException('use integers (smallest unit) or strings for amounts, not floats');
        if (is_int($v) && abs($v) > MAX_T) throw new \InvalidArgumentException('integer too large for JSON in other languages: use a string');
        if (is_object($v) && get_class($v) === 'stdClass') {
            $a = (array) $v;
            foreach ($a as $k => $_) if (str_starts_with((string) $k, "\0")) throw new \InvalidArgumentException('a name of an object cannot start with a zero byte in PHP');      // json_encode would leave it out
            ksort($a, SORT_STRING);
            return (object) array_map($in, $a);
        }
        if (is_object($v)) throw new \InvalidArgumentException('only arrays and stdClass objects can be signed');
        if (!is_array($v)) return $v;
        if (!array_is_list($v)) ksort($v, SORT_STRING);
        return array_map($in, $v);
    };
    return json_encode($norm($tx), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_LINE_TERMINATORS | JSON_THROW_ON_ERROR, 600);
}

final class TxVerifier
{
    public function __construct(private readonly Store $store, private readonly int $maxAgeMs = 60000) { span($maxAgeMs); }

    /** Accepts each signed transaction once. False also for data that cannot be a transaction, such as an amount with a decimal point. */
    public function accept(#[\SensitiveParameter] Key|string $key, mixed $tx, #[\SensitiveParameter] mixed $token): bool
    {
        if ($token instanceof \Stringable) $token = (string) $token;
        if (!is_string($token) || !is_array($tx) && !$tx instanceof \stdClass) return false;
        try { $s = canonical_tx($tx); } catch (\InvalidArgumentException|\JsonException) { return false; }
        if (!verify($key, $s, $token, 'tx', $this->maxAgeMs)) return false;
        $this->store->purge();
        return $this->store->add('tx', hash('sha256', $token), '1', $this->maxAgeMs * 2 + 2000);
    }
}

// ---------------------------------------------------------------------------
// Device link (spec section 9), suite X25519. For long-running PHP programs (CLI).
// PHP has no ML-KEM yet, so peers in other languages must also choose suite "X25519".
// ---------------------------------------------------------------------------

/** Keeps keys out of var_dump() and print_r(), and out of files made with serialize(), such as PHP sessions. */
trait Hidden
{
    public function __debugInfo(): array { return []; }
    public function __serialize(): array { return Key::$freezing ? get_object_vars($this) : throw new OsfException('it holds secret keys'); }
}

/** A planet token made for one connection (patent: 플래닛 토큰). All angles are 8-byte strings. */
final class PlanetToken
{
    use Hidden;
    public function __construct(
        public readonly string $addr, public readonly int $t1, private readonly string $lon, private readonly string $lat,
        private readonly string $az, private readonly string $wh, private readonly string $wv,
    ) {}

    private static function address(int $t1, string $lon, string $lat, string $az): string
    {
        return hash('sha256', LABEL . "|addr|{$t1}|" . bin2hex($lon) . '|' . bin2hex($lat) . '|' . bin2hex($az));
    }

    /** Give the stored planet a fresh random axis and express its point relative to that axis. */
    public static function create(Key $key, string $dev, int $t1): self
    {
        [$plon, $plat] = $key->planet($dev);
        $frac = function (string $b): float { $w = unpack('N2', $b); return ($w[1] + $w[2] / 4294967296) / 4294967296; };
        $q = function (float $rad): string {
            $f = $rad / (2 * M_PI);
            $f = ($f - floor($f)) * 4294967296;
            $hi = (int) floor($f);
            return pack('N2', $hi & 0xffffffff, (int) floor(($f - $hi) * 4294967296));
        };
        $dot = fn(array $a, array $b) => $a[0] * $b[0] + $a[1] * $b[1] + $a[2] * $b[2];
        $cross = fn(array $a, array $b) => [$a[1] * $b[2] - $a[2] * $b[1], $a[2] * $b[0] - $a[0] * $b[2], $a[0] * $b[1] - $a[1] * $b[0]];
        $lat = asin(max(-1.0, min(1.0, $frac($plat) * 2 - 1)));
        $lon = $frac($plon) * 2 * M_PI;
        $pt = [cos($lat) * cos($lon), cos($lat) * sin($lon), sin($lat)];
        $z = $frac(random_bytes(8)) * 2 - 1;
        $a = $frac(random_bytes(8)) * 2 * M_PI;
        $s = sqrt(max(0.0, 1 - $z * $z));
        $ax = [$s * cos($a), $s * sin($a), $z];
        $e1 = $cross($ax, abs($z) < 0.9 ? [0.0, 0.0, 1.0] : [1.0, 0.0, 0.0]);
        $n = sqrt($dot($e1, $e1));
        $e1 = [$e1[0] / $n, $e1[1] / $n, $e1[2] / $n];
        $e2 = $cross($ax, $e1);
        $nlon = $q(atan2($dot($pt, $e2), $dot($pt, $e1)));
        $nlat = $q(asin(max(-1.0, min(1.0, $dot($pt, $ax)))));
        $naz = rotate($q(atan2($e1[2], $e2[2])), random_bytes(8), 1);
        $odd = function (): string { $b = random_bytes(8); $b[7] = chr(ord($b[7]) | 1); return $b; };
        return new self(self::address($t1, $nlon, $nlat, $naz), $t1, $nlon, $nlat, $naz, $odd(), $odd());
    }

    /** lon . lat . az after rotating from t1 to t (24 bytes) */
    public function at(int $t): string
    {
        return rotate($this->lon, $this->wh, $t - $this->t1) . rotate($this->lat, $this->wv, $t - $this->t1) . $this->az;
    }

    public function predict(int $t): string
    {
        return hash('sha256', LABEL . "|pred|{$this->addr}|{$t}|" . implode('|', str_split(bin2hex($this->at($t)), 16)));
    }

    public function info(): string
    {
        return "{$this->addr}|{$this->t1}|" . implode('|', array_map('bin2hex', [$this->lon, $this->lat, $this->az, $this->wh, $this->wv]));
    }

    public static function parse(string $s): self
    {
        $f = explode('|', $s);
        if (count($f) !== 7) throw new Rejected('malformed');
        for ($i = 2; $i < 7; $i++) if (!preg_match('/^[0-9a-f]{16}$/D', $f[$i])) throw new Rejected('malformed');
        $t1 = parse_t($f[1]);
        $v = array_map('hex2bin', array_slice($f, 2));
        if (!hash_equals(self::address($t1, $v[0], $v[1], $v[2]), $f[0])) throw new Rejected('token address mismatch');
        return new self($f[0], $t1, ...$v);
    }
}

/** Established channel. Losing or reordering frames is harmless. */
final class Channel
{
    use Hidden;
    private const WINDOW = 1024;
    private int $seq = 0;
    private int $hi = -1;
    private array $seen = [];

    /** @internal */
    public function __construct(
        private string $tk, private string $rk, private ?PlanetToken $tt, private ?PlanetToken $rt,
        private readonly float $base, private readonly float $mono, private readonly int $deltaMs, public readonly int $expires, public readonly string $session,
    ) {}
    private function __clone() {}                         // two copies would use the same message keys

    public function time(): int { return (int) ($this->base + mono_ms() - $this->mono); }

    public function seal(string $data, int $type = 0): string
    {
        $t = $this->time();
        if ($this->tk === '' || $t >= $this->expires || $this->seq >= 4294967296) throw new OsfException('channel expired: make a new link');
        $seq = $this->seq++;
        return self::frame($this->tk, $this->tt, $type, $seq, $t, $data);
    }

    /** @internal exposed for the known-answer tests */
    public static function frame(string $k, PlanetToken $tok, int $type, int $seq, int $t, string $data): string
    {
        $head = chr(1) . chr($type) . pack('J2', $seq, $t);
        return $head . gcm_seal(hm($k, $head . $tok->at($t)), "\0\0\0\0" . pack('J', $seq), $data, $head);
    }

    public function open(string $frame): string { return $this->openTyped($frame)[1]; }

    /** @return array{0:int,1:string} type and data; throws Rejected malformed|expired|stale|replay|forged */
    public function openTyped(string $frame): array
    {
        if (strlen($frame) < 34 || $frame[0] !== "\1") throw new Rejected('malformed');
        $head = substr($frame, 0, 18);
        [, $seq, $t] = unpack('J2', $head, 2);
        $now = $this->time();
        if ($this->rk === '' || $now >= $this->expires) throw new Rejected('expired');
        if ($t < 0 || $t > MAX_T || abs($now - $t) > $this->deltaMs) throw new Rejected('stale');
        if ($seq < 0 || $seq >= 4294967296 || $seq <= $this->hi - self::WINDOW || isset($this->seen[$seq])) throw new Rejected('replay');
        $data = gcm_open(hm($this->rk, $head . $this->rt->at($t)), "\0\0\0\0" . pack('J', $seq), substr($frame, 18), $head)
            ?? throw new Rejected('forged');
        $this->seen[$seq] = true;                         // state changes only after authentication
        if ($seq > $this->hi) {
            $this->hi = $seq;
            if (count($this->seen) > 2 * self::WINDOW) {
                $this->seen = array_filter($this->seen, fn(int $s) => $s > $seq - self::WINDOW, ARRAY_FILTER_USE_KEY);
            }
        }
        return [ord($frame[1]), $data];
    }

    /** Forget the keys and both planets. */
    public function close(): void { $this->tk = $this->rk = ''; $this->tt = $this->rt = null; }
}

/** Handshake: connect()->hello(), then pass messages through step() until it returns null. */
final class Link
{
    use Hidden;
    private const SUITE = 'X25519';
    private int $n = 0;
    private bool $dead = false;
    public ?Channel $channel = null;
    public ?float $rttMs = null;
    /** @var array{0:string,1:string}|null addresses of the two planets once they have met */
    public ?array $planets = null;
    private string $x, $m1, $th, $prk, $hsA, $hsB;
    private int $tb, $ta, $peerT;
    private float $mono, $peerM, $start;
    private PlanetToken $t1, $t2;

    private function __construct(
        private readonly Key $k, private readonly string $me, private readonly string $peer, private readonly bool $ini,
        private readonly int $deltaMs, private readonly int $activeMs, private readonly ?float $maxRttMs,
    ) {
        foreach ([$me, $peer] as $id) {
            if (!preg_match('/^[^|\n]{1,128}$/Du', $id)) throw new \InvalidArgumentException('bad device id');
        }
        if ($me === $peer) throw new \InvalidArgumentException('the two device ids must differ');
        if ($maxRttMs !== null && !($maxRttMs >= 0 && $maxRttMs <= MAX_T)) throw new \InvalidArgumentException('a time has 0 to 2^53-1 milliseconds');       // NaN would allow any
    }

    public static function connect(#[\SensitiveParameter] Key|string $key, string $me, string $peer, int $deltaMs = 2000, int $activeMs = 3600000, ?float $maxRttMs = null): self
    {
        return new self(Key::of($key), $me, $peer, true, span($deltaMs), span($activeMs), $maxRttMs);
    }

    public static function accept(#[\SensitiveParameter] Key|string $key, string $me, string $peer, int $deltaMs = 2000, int $activeMs = 3600000, ?float $maxRttMs = null): self
    {
        return new self(Key::of($key), $me, $peer, false, span($deltaMs), span($activeMs), $maxRttMs);
    }

    public function hello(): string
    {
        if (!$this->ini || $this->n !== 0) throw new OsfException('hello() is the first call on the connecting side');
        $this->x = random_bytes(32);
        $nb = bin2hex(random_bytes(32));
        $this->tb = now_ms();
        $this->m1 = '1|' . self::SUITE . "|{$this->peer}|{$this->me}|{$nb}|{$this->tb}|" . bin2hex(sodium_crypto_scalarmult_base($this->x));
        $this->mono = $this->start = mono_ms();
        $this->n = 1;
        return self::js(['m' => $this->m1, 'tag' => tag($this->k, $this->tb, $nb, 'link1', hash('sha256', $this->m1))]);
    }

    public function step(string $msg): ?string
    {
        if ($this->dead) throw new Rejected('handshake already failed');
        if ($this->n > 0 && mono_ms() - $this->start > 30000) {
            $this->dead = true;
            throw new Rejected('handshake took too long');
        }
        try {
            return match ([$this->ini, $this->n]) {
                [false, 0] => $this->on1($msg), [true, 1] => $this->on2($msg), [false, 2] => $this->on3($msg),
                [true, 3] => $this->on4($msg), [false, 4] => $this->on5($msg), [true, 5] => $this->on6($msg),
                default => throw new OsfException('unexpected message'),
            };
        } catch (Rejected $e) {
            $this->dead = true;
            throw $e;
        } catch (\SodiumException | \InvalidArgumentException) {
            $this->dead = true;
            throw new Rejected('handshake failed');
        }
    }

    private static function js(array $a): string { return json_encode($a, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES); }

    /** @return string[] the '|' separated fields of m and the second member */
    private static function envelope(string $msg, string $second, int $fields): array
    {
        $d = json_decode($msg, true);
        if (!is_array($d) || !is_string($d['m'] ?? null) || !is_string($d[$second] ?? null)) throw new Rejected('malformed');
        $f = explode('|', $d['m']);
        if (count($f) !== $fields || $f[0] !== '1' || !preg_match('/^[0-9a-f]{64}$/D', $f[$fields - 1])) throw new Rejected('malformed');
        return [$d['m'], $d[$second], $f];
    }

    private function on1(string $msg): string
    {
        [$m1, $tag, $f] = self::envelope($msg, 'tag', 7);
        [, $suite, $a, $b, $nb, $tb, $pk] = $f;
        if (!verify_tag($this->k, parse_t($tb), $nb, $tag, 'link1', hash('sha256', $m1))) throw new Rejected('request not authentic');
        if ($suite !== self::SUITE || $a !== $this->me || $b !== $this->peer) throw new Rejected('wrong suite or identity');
        $x = random_bytes(32);
        $ss = sodium_crypto_scalarmult($x, hex2bin($pk));
        // The wall clock is read once; a later clock correction cannot disturb the link.
        $this->ta = $this->peerT = now_ms();
        $this->mono = $this->start = $this->peerM = mono_ms();
        $m2 = '1|' . bin2hex(random_bytes(32)) . "|{$this->ta}|" . bin2hex(sodium_crypto_scalarmult_base($x));
        $this->keys($m1, $m2, $ss);
        $this->t1 = PlanetToken::create($this->k, $this->me, $this->ta);              // claim 9 (a)
        $this->n = 2;
        return self::js(['m' => $m2, 'box' => $this->sealHs($this->hsA, 2, $this->t1->info())]);
    }

    private function on2(string $msg): string
    {
        $now = mono_ms();
        $rtt = $now - $this->mono;
        [$m2, $box, $f] = self::envelope($msg, 'box', 4);
        $this->keys($this->m1, $m2, sodium_crypto_scalarmult($this->x, hex2bin($f[3])));
        $this->x = '';
        $this->t1 = PlanetToken::parse($this->openHs($this->hsA, 2, $box));
        if ($this->t1->t1 !== parse_t($f[2])) throw new Rejected('malformed');
        $this->sample($rtt, $this->t1->t1);
        $t2 = $this->t1->t1 + (int) (mono_ms() - $now);          // never ahead of the peer's clock
        $this->n = 3;
        $this->mono = mono_ms();
        return $this->sealHs($this->hsB, 3, "{$t2}|" . $this->t1->predict($t2));      // claim 9 (b)
    }

    private function on3(string $msg): string
    {
        $rtt = mono_ms() - $this->mono;
        $this->checkPrediction($this->openHs($this->hsB, 3, $msg), $this->t1, $this->ta + $rtt + 50);
        $this->sample($rtt);
        $this->n = 4;
        $this->mono = mono_ms();
        return $this->sealHs($this->hsA, 4, 'connect|' . $this->linktime());
    }

    private function on4(string $msg): string
    {
        $rtt = mono_ms() - $this->mono;
        $f = explode('|', $this->openHs($this->hsA, 4, $msg));
        if (count($f) !== 2 || $f[0] !== 'connect') throw new Rejected('malformed');
        $this->sample($rtt, parse_t($f[1]));
        $this->relayCheck();
        $this->t2 = PlanetToken::create($this->k, $this->me, $this->linktime());        // claim 9 (c)
        $this->n = 5;
        return $this->sealHs($this->hsB, 5, $this->t2->info());
    }

    private function on5(string $msg): string
    {
        $rtt = mono_ms() - $this->mono;
        $this->t2 = PlanetToken::parse($this->openHs($this->hsB, 5, $msg));
        $this->sample($rtt);
        $this->relayCheck();
        $t2 = max($this->t2->t1, $this->linktime());
        $out = $this->sealHs($this->hsA, 6, "{$t2}|" . $this->t2->predict($t2));
        $this->finish();
        return $out;
    }

    private function on6(string $msg): ?string
    {
        $this->checkPrediction($this->openHs($this->hsA, 6, $msg), $this->t2, $this->linktime() + $this->rttMs + 50);
        $this->finish();
        return null;
    }

    private function checkPrediction(string $m, PlanetToken $tok, float $latest): void
    {
        $f = explode('|', $m);
        $t = parse_t($f[0]);
        if (count($f) !== 2 || $t < $tok->t1 || $t > $latest || !hash_equals($tok->predict($t), $f[1])) throw new Rejected('prediction does not match');
    }

    private function linktime(?float $now = null): int { return (int) ($this->peerT + ($now ?? mono_ms()) - $this->peerM); }

    /** Keep the shortest of two round trips: its midpoint estimate is wrong by at most rtt/2. */
    private function sample(float $rtt, ?int $peerT = null): void
    {
        if ($this->rttMs !== null && $rtt >= $this->rttMs) return;
        $this->rttMs = $rtt;
        if ($peerT !== null) [$this->peerT, $this->peerM] = [$peerT, $this->mono + $rtt / 2];
    }

    private function relayCheck(): void
    {
        if ($this->maxRttMs !== null && $this->rttMs > $this->maxRttMs) throw new Rejected('round trip too long (possible relay)');
    }

    private function keys(string $m1, string $m2, string $ikm): void
    {
        $this->th = hash('sha256', "{$m1}\n{$m2}", true);
        $this->prk = hm($this->k->mac(LABEL . '|link|' . bin2hex($this->th)), $ikm);
        $this->hsA = hm($this->prk, 'osf hs a>b' . $this->th . "\1");
        $this->hsB = hm($this->prk, 'osf hs b>a' . $this->th . "\1");
    }

    private function sealHs(string $k, int $n, string $s): string { return bin2hex(gcm_seal($k, str_repeat("\0", 11) . chr($n), $s, $this->th)); }

    private function openHs(string $k, int $n, string $hex): string
    {
        if (strlen($hex) % 2 || !preg_match('/^[0-9a-f]+$/D', $hex)) throw new Rejected('malformed');
        return gcm_open($k, str_repeat("\0", 11) . chr($n), hex2bin($hex), $this->th) ?? throw new Rejected('handshake failed');
    }

    private function finish(): void
    {
        $th = hash('sha256', $this->th . hash('sha256', $this->t1->info(), true) . hash('sha256', $this->t2->info(), true), true);
        $ka = hm($this->prk, 'osf ch a>b' . $th . "\1");
        $kb = hm($this->prk, 'osf ch b>a' . $th . "\1");
        $now = mono_ms();
        $base = (float) $this->linktime($now);
        $exp = min($this->t1->t1, $this->t2->t1) + $this->activeMs;
        $s = substr(bin2hex($th), 0, 16);
        $this->channel = $this->ini ? new Channel($kb, $ka, $this->t2, $this->t1, $base, $now, $this->deltaMs, $exp, $s)
            : new Channel($ka, $kb, $this->t1, $this->t2, $base, $now, $this->deltaMs, $exp, $s);
        $this->planets = [$this->t1->addr, $this->t2->addr];
        $this->prk = $this->hsA = $this->hsB = '';
        unset($this->t1, $this->t2);                      // the channel has its own references
        $this->n = 6;
    }
}

/**
 * Two planets made for one act, gone when it is done (spec section 10). For long-running PHP programs, like Link.
 *
 *     $door = Meeting::accept($key, 'door', 'phone', ['open']);
 *     $phone = Meeting::request($key, 'phone', 'door', 'open');
 *     $m = $phone->start();                             // pass messages back and forth until step() returns null
 *
 * Ends with finish() on either side, end(), $idleMs without a valid message from the peer (null: no limit), or $activeMs.
 * Forged or damaged messages are refused and do not end it.
 */
final class Meeting
{
    use Hidden;
    private const DATA = 0, ACT = 1, FINAL = 2;
    /** For the program that uses it. */
    public mixed $note = null;
    private ?Channel $ch = null;
    private float $heard = 0.0;
    private bool $ready = false;
    private ?array $planets = null;

    private function __construct(private ?Link $link, private readonly string $peer, private ?string $act, private string $data, private readonly ?array $allowed, private readonly ?int $idleMs)
    {
        if ($idleMs !== null) span($idleMs);
    }

    public static function request(#[\SensitiveParameter] Key|string $key, string $me, string $peer, string $act, string $data = '', ?int $idleMs = 60000, int $deltaMs = 2000, int $activeMs = 3600000, ?float $maxRttMs = null): self
    {
        if ($act === '' || strlen($act) > 64 || !preg_match('//u', $act)) throw new \InvalidArgumentException('an act has a name of 1 to 64 bytes');
        return new self(Link::connect($key, $me, $peer, $deltaMs, $activeMs, $maxRttMs), $peer, $act, $data, null, $idleMs);
    }

    /** @param string[] $allowed names of the acts this side carries out */
    public static function accept(#[\SensitiveParameter] Key|string $key, string $me, string $peer, array $allowed, ?int $idleMs = 60000, int $deltaMs = 2000, int $activeMs = 3600000, ?float $maxRttMs = null): self
    {
        return new self(Link::accept($key, $me, $peer, $deltaMs, $activeMs, $maxRttMs), $peer, null, '', $allowed, $idleMs);
    }

    /** What is asked for; on the accepting side known when ready(). */
    public function act(): ?string { return $this->act; }
    public function data(): string { return $this->data; }
    /** Name of the other side, as given to request() or accept(). */
    public function peer(): string { return $this->peer; }
    public function ready(): bool { return $this->ready; }
    /** @return array{0:string,1:string}|null addresses of the two planets */
    public function planets(): ?array { return $this->planets; }

    public function start(): string { return $this->there()->hello(); }

    /** The next message for the peer, or null when there is nothing to send; then ready() is true. */
    public function step(string $msg): ?string
    {
        $link = $this->there();
        if ($this->ready) throw new OsfException('the planets have met: use say() and hear()');
        if ($this->ch === null) {
            try { $out = $link->step($msg); } catch (Rejected $e) { $this->end(); throw $e; }
            if ($link->channel !== null) {
                [$this->ch, $this->heard, $this->planets] = [$link->channel, mono_ms(), $link->planets];
                if ($this->allowed === null) {
                    $out = $this->ch->seal(chr(strlen($this->act)) . $this->act . $this->data, self::ACT);
                    $this->ready = true;
                }
            }
            return $out;
        }
        [$type, $d] = $this->ch->openTyped($msg);
        $len = $d === '' ? 0 : ord($d[0]);
        $act = substr($d, 1, $len);
        $bad = $type !== self::ACT || $len < 1 || $len > 64 || strlen($act) !== $len || !preg_match('//u', $act);
        if ($bad || !in_array($act, $this->allowed, true)) {
            $this->end();
            throw new Rejected($bad ? 'malformed' : 'act not allowed');
        }
        [$this->act, $this->data, $this->ready, $this->heard] = [$act, substr($d, 1 + $len), true, mono_ms()];
        return null;
    }

    public function say(string $data): string { return $this->channel()->seal($data, self::DATA); }

    /** Data from the peer. After the peer's finish() the planets are gone and alive() is false. */
    public function hear(string $msg): string
    {
        [$type, $d] = $this->channel()->openTyped($msg);
        $this->heard = mono_ms();
        if ($type !== self::DATA && $type !== self::FINAL) throw new Rejected('malformed');
        if ($type === self::FINAL) $this->end();
        return $d;
    }

    /** Last message of the act. This side's planets are gone at once, the peer's when the message arrives. */
    public function finish(string $data = ''): string
    {
        $out = $this->channel()->seal($data, self::FINAL);
        $this->end();
        return $out;
    }

    /**
     * For web sites, where PHP forgets everything between two requests: the encrypted state of this meeting. Keep it in a
     * Store and get it back with take(), so that one state is used once. It can only be continued on the same server.
     */
    public function freeze(#[\SensitiveParameter] Key|string $master): string
    {
        $this->there();
        Key::$freezing = true;
        try { $s = serialize([now_ms() - mono_ms(), $this]); } finally { Key::$freezing = false; }
        return encrypt($master, $s, 'meeting');
    }

    public static function thaw(#[\SensitiveParameter] Key|string $master, string $state): self
    {
        [$boot, $m] = unserialize(decrypt($master, $state, 'meeting'), ['allowed_classes' => [self::class, Link::class, Channel::class, Key::class, PlanetToken::class]]);
        // the times inside count from the start of the machine
        if (abs(now_ms() - mono_ms() - $boot) > 1000) throw new Rejected('this server was restarted or its clock was changed');
        return $m;
    }

    /** Forget both planets and all keys. PHP cannot guarantee that memory is wiped. */
    public function end(): void
    {
        $this->ch?->close();
        $this->link = $this->ch = null;
    }

    public function alive(): bool
    {
        if ($this->ch !== null && ($this->ch->time() >= $this->ch->expires || $this->idleMs !== null && mono_ms() - $this->heard > $this->idleMs)) $this->end();
        return $this->ch !== null;
    }

    private function there(): Link
    {
        if ($this->ch !== null) $this->alive();
        return $this->link ?? throw new Rejected('the planets are gone');
    }

    private function channel(): Channel
    {
        if (!$this->alive() && $this->link === null) throw new Rejected('the planets are gone');
        if (!$this->ready) throw new OsfException('the planets have not met yet');
        return $this->ch;
    }
}

/**
 * A planet as large as the data it carries, with a limited life (spec section 11). Its owner keeps it.
 *
 *     $planet = new StoragePlanet(filesize('film.mp4'), 8 * 3600_000, 'ET');
 *     $planet->pack(fopen('film.mp4', 'rb'), fopen('film.osf', 'wb'));     // film.osf may be copied anywhere
 *     $m = $planet->meeting($key, 'me');                                  // ET asks: see Visitor
 *     $reply = $planet->answer($m, $message);
 *
 * The keys of the pieces come only from the planet. When its life ends they cannot be made any more. What the recipient has
 * read before the end stays with the recipient. A web site keeps the planet between two requests with save() and load().
 */
final class StoragePlanet
{
    public const ACT = 'osf.storage';
    /** @internal */
    public const PIECE = 1 << 20, MAGIC = "OSFSTOR\n";
    /** Public name of the planet. It is also in the packed file. */
    public readonly string $id;
    /** Beginning of its life, in milliseconds since 1970. */
    public readonly int $born;
    private ?string $seed;
    private float $end;                                  // on the monotonic clock, so that setting the clock back does not add to the life
    private bool $packed = false;

    /** @param int $size most bytes it can carry @param int $lifeMs from now */
    public function __construct(public readonly int $size, public readonly int $lifeMs, public readonly string $recipient)
    {
        if ($size < 0 || $lifeMs <= 0 || $lifeMs > MAX_T || $size > MAX_T || !preg_match('/^[^|\n]{1,128}$/Du', $recipient)) throw new \InvalidArgumentException('bad size, life or recipient');
        [$this->id, $this->seed, $this->born, $this->end] = [random_bytes(16), random_bytes(32), now_ms(), mono_ms() + $lifeMs];
    }

    /** Radius of a sphere with one unit of volume per byte. */
    public function radius(): float { return (3 * $this->size / (4 * M_PI)) ** (1 / 3); }

    /** False from the end of its life. A planet that has once ended stays ended. */
    public function alive(): bool
    {
        $age = now_ms() - $this->born;
        if ($age < -1000 || $age >= $this->lifeMs || mono_ms() >= $this->end) $this->end();
        return $this->seed !== null;
    }

    /** End its life now. Delete every text made by save() as well. */
    public function end(): void { $this->seed = null; }

    private function key(string $index): string
    {
        if (!$this->alive()) throw new Rejected('the planet is gone');
        return hm($this->seed, LABEL . '|storage|' . $this->id . $index);
    }

    /**
     * Encrypt everything from one open file into another, once, and return the number of bytes read.
     * @param resource $in
     * @param resource $out
     */
    public function pack($in, $out): int
    {
        if ($this->packed) throw new OsfException('the planet is already loaded');
        $this->packed = true;
        write_full($out, self::MAGIC . $this->id);
        $piece = read_full($in, self::PIECE);
        for ($i = $n = 0; ; $i++) {
            $next = strlen($piece) === self::PIECE ? read_full($in, self::PIECE) : '';
            $n += strlen($piece);
            if ($n > $this->size) throw new OsfException('the planet is too small for this data');
            write_full($out, gcm_seal($this->key(pack('J', $i)), str_repeat("\0", 12), $piece, self::aad($this->id, $i, $next === '')));
            if ($next === '') return $n;
            $piece = $next;
        }
    }

    /** The owner's side of a meeting with the recipient. When it is ready, give every message to answer(). $options: named options of Meeting::accept(). */
    public function meeting(#[\SensitiveParameter] Key|string $key, string $me, int|float|null ...$options): Meeting
    {
        return Meeting::accept($key, $me, $this->recipient, [self::ACT], ...$options);
    }

    /** The key of the piece the recipient asked for in meeting $m. When the planet has ended, the meeting ends without a key. */
    public function answer(Meeting $m, string $msg): string
    {
        $q = $m->hear($msg);
        if ($m->act() !== self::ACT || $m->peer() !== $this->recipient || $m->data() !== $this->id || strlen($q) !== 8) {
            $m->end();
            throw new Rejected('malformed');
        }
        return $this->alive() ? $m->say($this->key($q)) : $m->finish();
    }

    /** Encrypted text that load() accepts until the life ends. */
    public function save(#[\SensitiveParameter] Key|string $key): string
    {
        if (!$this->alive()) throw new Rejected('the planet is gone');
        // two copies could be loaded with different data under the same keys
        if (!$this->packed) throw new OsfException('load the planet with pack() before saving it');
        return encrypt($key, json_encode([$this->size, $this->lifeMs, $this->recipient, $this->born, bin2hex($this->id), bin2hex($this->seed), true], JSON_THROW_ON_ERROR), 'storage-planet');
    }

    /** Read what save(), here or in another language, has written. */
    public static function load(#[\SensitiveParameter] Key|string $key, string $text): self
    {
        [$size, $life, $to, $born, $id, $seed] = json_decode(decrypt($key, $text, 'storage-planet'), true, 4, JSON_THROW_ON_ERROR);
        $p = (new \ReflectionClass(self::class))->newInstanceWithoutConstructor();
        [$p->size, $p->lifeMs, $p->recipient, $p->born, $p->id, $p->seed, $p->packed, $p->end] = [$size, $life, $to, $born, hex2bin($id), hex2bin($seed), true, mono_ms() + $born + $life - now_ms()];
        return $p->alive() ? $p : throw new Rejected('the planet is gone');
    }

    /** @internal */
    public static function aad(string $id, int $i, bool $last): string { return $id . pack('J', $i) . ($last ? "\1" : "\0"); }

    public function __debugInfo(): array { return ['id' => bin2hex($this->id), 'size' => $this->size, 'recipient' => $this->recipient, 'alive' => $this->alive()]; }
    public function __serialize(): array { throw new OsfException('use save()'); }
    /** Two copies could be loaded with different data under the same keys. */
    private function __clone() {}
}

/** The recipient's side of a StoragePlanet: reads a packed file, one meeting per viewing. */
final class Visitor
{
    private const HEAD = 24, SEALED = StoragePlanet::PIECE + 16;
    /** Public name of the planet the file belongs to. */
    public readonly string $id;
    /** Number of pieces in the file. Every piece but the last has 1 MiB of data. */
    public readonly int $pieces;

    /** @param resource $file open packed file */
    public function __construct(private readonly mixed $file)
    {
        $head = $this->bytes(0, self::HEAD);
        if (strlen($head) !== self::HEAD || !str_starts_with($head, StoragePlanet::MAGIC)) throw new Rejected('not a storage planet');
        $this->id = substr($head, 8);
        fseek($file, 0, SEEK_END);
        $this->pieces = max(1, intdiv(ftell($file) - self::HEAD + self::SEALED - 1, self::SEALED));
    }

    /** The recipient's side of a meeting with the owner. $options: named options of Meeting::request(). */
    public function meeting(#[\SensitiveParameter] Key|string $key, string $me, string $owner, int|float|null ...$options): Meeting
    {
        return Meeting::request($key, $me, $owner, StoragePlanet::ACT, $this->id, ...$options);
    }

    /** Message that asks for piece $i, counted from 0. */
    public function ask(Meeting $m, int $i): string { return $m->say(pack('J', $this->check($i))); }

    /** Data of piece $i, given the owner's reply to ask(). */
    public function read(Meeting $m, int $i, string $reply): string
    {
        $this->check($i);
        $k = $m->hear($reply);
        if (strlen($k) !== 32) throw new Rejected('the planet is gone');
        return gcm_open($k, str_repeat("\0", 12), $this->bytes(self::HEAD + $i * self::SEALED, self::SEALED), StoragePlanet::aad($this->id, $i, $i === $this->pieces - 1))
            ?? throw new Rejected('wrong key, altered or truncated file');
    }

    private function check(int $i): int { return $i >= 0 && $i < $this->pieces ? $i : throw new \OutOfRangeException('no such piece'); }

    private function bytes(int $at, int $most): string
    {
        if (fseek($this->file, $at) !== 0) throw new OsfException('cannot seek in this file');
        return read_full($this->file, $most);
    }
}

/** Storage that one owner has. Planets take part of it and give it back when they end. */
final class Space
{
    /** @var StoragePlanet[] */
    private array $planets = [];
    public function __construct(public readonly int $capacity) {}

    /** Bytes that no living planet has taken. */
    public function free(): int
    {
        $this->planets = array_filter($this->planets, fn(StoragePlanet $p) => $p->alive());
        return $this->capacity - array_sum(array_map(fn(StoragePlanet $p) => $p->size, $this->planets));
    }

    public function create(int $size, int $lifeMs, string $recipient): StoragePlanet
    {
        if ($size > $this->free()) throw new OsfException('not enough space left');
        return $this->planets[] = new StoragePlanet($size, $lifeMs, $recipient);
    }
}

}

namespace {

/** Create a key. Keep it secret: whoever has it has your access. */
function osf_new_key(): string { return OSF\Key::new()->text(); }
/** Encrypt text or bytes. $aad must be given again to decrypt, e.g. the row id. */
function osf_encrypt(#[\SensitiveParameter] string $key, #[\SensitiveParameter] string $data, string $aad = ''): string { return OSF\encrypt($key, $data, $aad); }
/** Throws OSF\Rejected if the key is wrong or anything was altered. */
function osf_decrypt(#[\SensitiveParameter] string $key, string $box, string $aad = ''): string { return OSF\decrypt($key, $box, $aad); }
function osf_encrypt_file(#[\SensitiveParameter] string $key, string $src, string $dst): void { OSF\file_transform($key, $src, $dst, true); }
function osf_decrypt_file(#[\SensitiveParameter] string $key, string $src, string $dst): void { OSF\file_transform($key, $src, $dst, false); }
function osf_sign(#[\SensitiveParameter] string $key, string $data, string $purpose = 'data'): string { return OSF\sign($key, $data, $purpose); }
function osf_verify(#[\SensitiveParameter] string $key, string $data, mixed $token, string $purpose = 'data', ?int $maxAgeMs = null): bool { return OSF\verify($key, $data, $token, $purpose, $maxAgeMs); }
function osf_lock_key(#[\SensitiveParameter] string $key, #[\SensitiveParameter] string $password): string { return OSF\lock_key($key, $password); }
function osf_unlock_key(string $locked, #[\SensitiveParameter] string $password): string { return OSF\unlock_key($locked, $password); }

}
