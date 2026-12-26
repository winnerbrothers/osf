<?php
// php php/tests.php — known answers from the Python reference plus behaviour tests. Exit code 1 on failure.
declare(strict_types=1);
error_reporting(E_ALL);
set_error_handler(function ($n, $m, $f, $l) { if (error_reporting() & $n) throw new ErrorException($m, 0, $n, $f, $l); return false; });
require __DIR__ . '/osf.php';
use OSF\{Channel, FileStore, Key, Link, LoginClient, LoginServer, PdoStore, PlanetToken, Rejected, Meeting};

$n = 0; $fail = 0;
function ok(bool $c, string $what): void { global $n, $fail; $n++; if (!$c) { $fail++; echo "FAIL $what\n"; } }
function refused(callable $f): bool { try { $f(); return false; } catch (Rejected | OSF\ServerNotAuthentic) { return true; } }

$kat = json_decode(file_get_contents(__DIR__ . '/../kat/vectors.json'), true, 512, JSON_THROW_ON_ERROR);
foreach ($kat['tags'] as $i => $v) {
    $k = Key::parse($v['key']);
    ok($k->text() === $v['key'] && $k->fingerprint() === $v['fingerprint'], "key $i");
    ok(array_map('bin2hex', $k->planet()) === $v['planet'], "planet $i");
    ok($k->state($v['t']) === $v['state'] && bin2hex($k->stateKey($v['t'])) === $v['stateKey'], "state $i");
    ok(OSF\tag($k, $v['t'], $v['nonce'], $v['domain'], $v['aad']) === $v['tag'], "tag $i");
}
foreach ($kat['boxes'] as $i => $v) ok(hash('sha256', osf_decrypt($v['key'], $v['box'], $v['aad'])) === $v['plainSha256'], "box $i");
foreach ($kat['signed'] as $i => $v) ok(osf_verify($v['key'], $v['data'], $v['token'], $v['purpose']), "signed $i");
foreach ($kat['tokens'] as $i => $v) {
    $t = PlanetToken::parse($v['token']);
    ok($t->info() === $v['token'] && $t->predict($v['t']) === $v['predict'], "token $i");
}
foreach ($kat['frames'] as $i => $v) {
    $f = Channel::frame(hex2bin($v['dirKey']), PlanetToken::parse($v['token']), $v['type'], $v['seq'], $v['t'], hex2bin($v['dataHex']));
    ok(bin2hex($f) === $v['frame'], "frame $i");
}
foreach ($kat['tx'] as $i => $v) ok(OSF\canonical_tx($v['tx']) === $v['canonical'], "tx $i");

$k = osf_new_key();
foreach (['', '안녕 🌍', random_bytes(70000)] as $m) ok(osf_decrypt($k, osf_encrypt($k, $m, 'a'), 'a') === $m, 'roundtrip');
$c = osf_encrypt($k, 'secret');
for ($i = 0; $i < strlen($c); $i++) foreach (['0', 'A', '.'] as $r) if ($c[$i] !== $r) {
    ok(refused(fn() => osf_decrypt($k, substr_replace($c, $r, $i, 1))), "altered char $i");
}
ok(refused(fn() => osf_decrypt(osf_new_key(), $c)) && refused(fn() => osf_decrypt($k, $c, 'x')), 'wrong key or aad');
ok(refused(fn() => osf_unlock_key(osf_lock_key($k, 'pw'), 'pW')) && osf_unlock_key(osf_lock_key($k, 'pw'), 'pw') === $k, 'password');
ok(!osf_verify($k, 'x', '') && !osf_verify($k, 'y', osf_sign($k, 'x')) && !osf_verify($k, 'x', osf_sign($k, 'x', 'tx')), 'sign');
ok(!str_contains(print_r(Key::parse($k), true), substr($k, 20, 20)), 'print_r hides the key');

$dir = sys_get_temp_dir() . '/osf-test-' . bin2hex(random_bytes(6));
mkdir($dir);
foreach ([0, 1, 65535, 65536, 65537, 200000] as $len) {
    file_put_contents("$dir/a", $d = $len ? random_bytes($len) : '');
    osf_encrypt_file($k, "$dir/a", "$dir/b");
    osf_decrypt_file($k, "$dir/b", "$dir/c");
    ok(file_get_contents("$dir/c") === $d, "file $len");
    unlink("$dir/c");
    file_put_contents("$dir/b", substr(file_get_contents("$dir/b"), 0, -1));
    ok(refused(fn() => osf_decrypt_file($k, "$dir/b", "$dir/c")) && !file_exists("$dir/c"), "cut file $len");
}
array_map('unlink', glob("$dir/{,.}[!.]*", GLOB_BRACE)); 

$stores = ['files' => new FileStore("$dir/store")];
if (extension_loaded('pdo_sqlite')) $stores['sqlite'] = new PdoStore(new PDO('sqlite::memory:'));
foreach (['mysql', 'pgsql'] as $db) if ($dsn = getenv('OSF_DB_' . strtoupper($db))) {      // "dsn|user|password"
    $stores[$db] = new PdoStore(new PDO(...explode('|', $dsn)), 'osf_' . bin2hex(random_bytes(4)));
}
foreach ($stores as $name => $st) {
    $srv = new LoginServer(osf_new_key(), $st);
    $uk = $srv->enroll('이순신');
    $c = new LoginClient('이순신', $uk);
    $h = $c->start();
    $a = $c->answer($srv->challenge($h['user'], $h['nonce']));
    ok(($tok = $srv->login($a)) !== null && $srv->whoami($tok) === '이순신', "$name login");
    ok($srv->login($a) === null, "$name replay refused");
    try { $srv->enroll('이순신'); ok(false, "$name takeover"); } catch (OSF\AlreadyEnrolled) { ok(true, ''); }
    $evil = new LoginServer(osf_new_key(), new FileStore("$dir/evil"));
    $h = $c->start();
    ok(refused(fn() => $c->answer($evil->challenge($h['user'], $h['nonce']))), "$name fake server");
    $bank = new LoginServer(osf_new_key(), new FileStore("$dir/bank$name"), site: 'https://bank.example');      // reached through a relaying site
    $bk = $bank->enroll('이순신');
    $via = function (string $site) use ($bank, $bk) { $c = new LoginClient('이순신', $bk, $site); $h = $c->start(); return $bank->login($c->answer($bank->challenge($h['user'], $h['nonce']))); };
    ok($via('https://bank.example') !== null, "$name login bound to its site");
    foreach (['https://evil.example', 'http://bank.example', ''] as $s) ok(refused(fn() => $via($s)), "$name relayed login");
    // new key in one step; a login with the old key that is under way at that moment must not leave a session
    $hook = new class($st) implements OSF\Store {
        public ?\Closure $before = null; public ?string $id = null;
        public function __construct(private OSF\Store $s) {}
        public function put(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): void { if ($kind === 'sess' && $this->before) { ($this->before)(); $this->id = $id; } $this->s->put($kind, $id, $val, $ttlMs, $grp); }
        public function add(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): bool { return $this->s->add($kind, $id, $val, $ttlMs, $grp); }
        public function get(string $kind, string $id): ?string { return $this->s->get($kind, $id); }
        public function take(string $kind, string $id): ?string { return $this->s->take($kind, $id); }
        public function delete(string $kind, string $id): bool { return $this->s->delete($kind, $id); }
        public function deleteGroup(string $kind, string $grp): int { return $this->s->deleteGroup($kind, $grp); }
        public function purge(): int { return $this->s->purge(); }
    };
    $rs = new LoginServer(osf_new_key(), $hook);
    $k1 = $rs->enroll('김좌진');
    $go = function (string $k) use ($rs) { $c = new LoginClient('김좌진', $k); $h = $c->start(); return $rs->login($c->answer($rs->challenge($h['user'], $h['nonce']))); };
    $t1 = $go($k1); $k2 = $rs->replaceKey('김좌진'); $t2 = $go($k2);
    ok($rs->whoami($t1) === null && $rs->whoami($t2) === '김좌진' && refused(fn() => $go($k1)), "$name replaceKey");
    try { $rs->replaceKey('없음'); ok(false, "$name replaceKey needs a user"); } catch (\InvalidArgumentException) { ok(!$rs->isEnrolled('없음'), ''); }
    $hook->before = fn() => $rs->replaceKey('김좌진');
    ok($go($k2) === null && $hook->id !== null && $st->get('sess', $hook->id) === null, "$name key replaced during a login");
    if (extension_loaded('sodium')) {       // login with two planets made for it; every message in another request
        $hook->before = null;
        $ms = new LoginServer(osf_new_key(), $hook, site: 'https://bank.example');
        foreach (['', 'a|b', "a\nb", str_repeat('x', 129), "\xff", 'https://bank.example'] as $u) { try { $ms->enroll($u); ok(false, 'a name that could not log in'); } catch (InvalidArgumentException) { ok(true, ''); } }
        $mk = $ms->enroll('안중근');
        $meet = function (string $k, string $user = '안중근', string $at = 'https://bank.example', string $act = 'login', array $acts = ['login']) use ($ms) {
            $b = Meeting::request($k, $user, $at, $act); $a = $ms->meet($user, $acts); $m = $b->start();
            while (($m = $a->step($m)) !== null) { $id = $ms->hold($a); $m = $b->step($m); $a = $ms->resume($id); ok(refused(fn() => $ms->resume($id)), 'a held meeting works once'); }
            $t = $ms->session($a); $b->hear($a->finish()); ok(!$a->alive() && !$b->alive() && $ms->session($a) === null, 'gone after the login');
            return $t;
        };
        ok($ms->whoami($meet($mk)) === '안중근', "$name login by meeting");
        foreach ([[osf_new_key()], [$mk, '없음'], [$mk, '안중근', 'https://evil.example'], [$mk, '안중근', 'https://bank.example', 'transfer']] as $i => $args) ok(refused(fn() => $meet(...$args)), "$name login by meeting refused $i");
        foreach ([null, 'a|b', '', 'https://bank.example'] as $u) ok(refused(fn() => $ms->meet($u)), "$name bad user");
        foreach ([null, 'x', str_repeat('0', 32)] as $i) ok(refused(fn() => $ms->resume($i)), "$name bad number");
        ok($meet($mk, act: 'transfer', acts: ['transfer']) === null, "$name a transfer opens no session");
        $hook->before = fn() => $ms->replaceKey('안중근');
        ok($meet($mk) === null && refused(fn() => $meet($mk)), "$name key replaced during a login by meeting");
    }
    ok($srv->logoutEverywhere('이순신') === 1 && $srv->whoami($tok) === null, "$name logout everywhere");
    foreach ([null, 'x', [], ['id' => 1, 'time' => 1], ['id' => 'q', 'time' => 1, 'tag' => []]] as $j) ok($srv->login($j) === null, "$name junk");
    $v = new OSF\TxVerifier($st);
    $s = osf_sign($uk, OSF\canonical_tx(['to' => '김좌진', 'amount' => 5]), 'tx');
    ok($v->accept($uk, ['amount' => 5, 'to' => '김좌진'], $s) && !$v->accept($uk, ['amount' => 5, 'to' => '김좌진'], $s), "$name tx once");
}

if (extension_loaded('sodium')) {
    $b = Link::connect($k, 'uav', 'gcs'); $a = Link::accept($k, 'gcs', 'uav');
    for ($m = $b->hello(), $s = $a; $m !== null; $s = $s === $a ? $b : $a) $m = $s->step($m);
    ok($a->channel->session === $b->channel->session, 'link session');
    $fr = [];
    for ($i = 0; $i < 3000; $i++) $fr[] = $a->channel->seal("m$i");
    $good = true;
    foreach ($fr as $i => $f) if ($i % 5) $good = $good && $b->channel->open($f) === "m$i";
    ok($good, 'frames with loss');
    ok(refused(fn() => $b->channel->open($fr[2999])) && refused(fn() => $b->channel->open($fr[1])), 'replay refused');
    ok(refused(fn() => $a->channel->open($a->channel->seal('x'))), 'reflection refused');
    ok(refused(fn() => Link::accept($k, 'gcs', 'other')->step(Link::connect($k, 'uav', 'gcs')->hello())), 'identity');

    // meetings: two planets for one act
    $run = function (Meeting $b, Meeting $a, ?array &$log = null): array { $log = []; for ($m = $b->start(), $s = $a; $m !== null; $s = $s === $a ? $b : $a) { $log[] = $m; $m = $s->step($m); } return [$b, $a]; };
    $meet = fn(string $key, string $me, string $peer, string $act, string $data = '', ?int $idle = 60000, int $active = 3600000) => $run(Meeting::request($key, $me, $peer, $act, $data, $idle, activeMs: $active), Meeting::accept($key, $peer, $me, [$act], $idle, activeMs: $active));
    $ms = [$meet(osf_new_key(), '이순신', '김좌진', '대화'), $meet($k, '이순신', '정문', '열기', '1'), $meet($k, '이순신', '정문', '열기', '2')];
    $all = [];
    foreach ($ms as [$b, $a]) { ok($b->planets() === $a->planets() && $a->ready() && $b->ready() && $a->alive() && $b->alive(), 'meeting'); array_push($all, ...$b->planets()); }
    ok(count(array_unique($all)) === 6, 'six planets');
    [$b, $a] = $ms[1];
    ok($a->act() === '열기' && $a->data() === '1', 'act and data');
    $f = $b->say('x');
    ok(refused(fn() => $ms[0][1]->hear($f)) && refused(fn() => $ms[2][1]->hear($f)) && $ms[0][1]->alive() && $ms[2][1]->alive() && $a->hear($f) === 'x', 'frame of another meeting');
    $good = true;
    for ($i = 0; $i < 200; $i++) $good = $good && refused(fn() => $a->hear(random_bytes(60)));
    ok($good && $a->alive(), 'garbage does not end it');
    $spare = $b->say('again'); $done = $a->finish('완료');
    ok(!$a->alive() && $b->hear($done) === '완료' && !$b->alive(), 'final message');
    foreach ([fn() => $a->hear($spare), fn() => $b->hear($done), fn() => $b->say('x'), fn() => $a->finish(), fn() => $b->step($spare)] as $i => $g) ok(refused($g), "gone $i");
    $run(Meeting::request($k, 'b', 'a', 'open'), Meeting::accept($k, 'a', 'b', ['open']), $log);
    $door = Meeting::accept($k, 'a', 'b', ['open']); $door->step($log[0]);
    ok(count($log) === 7 && refused(fn() => $door->step($log[2])) && !$door->ready() && refused(fn() => $door->step($log[2])), 'recorded meeting');
    for ($at = 2; $at < 6; $at++) {                       // one encoding per value: upper case is refused in messages 3 to 6
        $b = Meeting::request($k, 'b', 'a', 'open'); $a = Meeting::accept($k, 'a', 'b', ['open']); $m = $b->start(); $s = $a;
        for ($i = 0; $i < $at; $i++) { $m = $s->step($m); $s = $s === $a ? $b : $a; }
        ok(strtoupper($m) !== $m && refused(fn() => $s->step(strtoupper($m))) && !$s->alive(), 'upper case ' . ($at + 1));
    }
    foreach ([[osf_new_key(), 'b', 'open'], [$k, 'c', 'open'], [$k, 'b', 'admin']] as $i => [$key, $me, $act]) {
        $a = Meeting::accept($k, 'a', 'b', ['open']);
        ok(refused(fn() => $run(Meeting::request($key, $me, 'a', $act), $a)) && !$a->alive() && !$a->ready(), "wrong partner or act $i");
    }
    [$b, $a] = $meet($k, 'b', 'a', 'x', '', 100); $late = $b->say('late');
    [$d, $c] = $meet($k, 'b', 'a', 'x', '', null, 120); ok($c->alive() && $d->alive(), 'before the end of its life');
    usleep(160_000);
    ok(!$a->alive() && refused(fn() => $a->hear($late)), 'silent peer');
    ok(!$c->alive() && !$d->alive(), 'end of its life');
    // a web server handles every message in another PHP request
    $mk = osf_new_key(); $a = Meeting::accept($k, 'a', 'b', ['x']); $b = Meeting::request($k, 'b', 'a', 'x', 'd');
    for ($m = $b->start(), $times = 0; ($m = $a->step($m)) !== null; $times++) { $box = $a->freeze($mk); $a = Meeting::thaw($mk, $box); $m = $b->step($m); }
    ok($times === 3 && $a->act() === 'x' && $b->hear($a->finish('ok')) === 'ok' && !$b->alive(), 'frozen between messages');
    ok(refused(fn() => Meeting::thaw(osf_new_key(), $box)) && refused(fn() => $a->freeze($mk)), 'frozen state is encrypted');
    foreach (['', str_repeat('가', 22), "\xff"] as $act) { try { Meeting::request($k, 'b', 'a', $act); ok(false, 'bad act name'); } catch (InvalidArgumentException) { ok(true, ''); } }
    try { Meeting::request($k, 'b', 'a', 'x')->say('early'); ok(false, 'early'); } catch (OSF\OsfException) { ok(true, ''); }
}
{   // a removed user has no session, not even from a login begun before, and cannot log in
    $S = 'https://bank.example'; $s = new LoginServer(osf_new_key(), new FileStore("$dir/gone"), site: $S); $key = osf_new_key(); $s->enroll('안중근', $key);
    $go = function () use ($s, $key, $S) { $b = Meeting::request($key, '안중근', $S, 'login'); $a = $s->meet('안중근'); for ($m = $b->start(); ($m = $a->step($m)) !== null;) $m = $b->step($m); return $a; };
    $t = $s->session($go()); $late = $go(); ok($s->whoami($t) === '안중근', 'logged in');
    $s->remove('안중근'); ok($s->whoami($t) === null && !$s->isEnrolled('안중근'), 'removed'); ok($s->session($late) === null, 'login begun before the removal'); ok(refused($go), 'login of a removed user');
}
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) $f->isDir() ? rmdir((string) $f) : unlink((string) $f);
rmdir($dir);
echo implode(', ', array_keys($stores)) . ": $n checks, $fail failed\n";
exit($fail ? 1 : 0);
