<?php
// php php/tests.php — known answers from the Python reference plus behaviour tests. Exit code 1 on failure.
declare(strict_types=1);
error_reporting(E_ALL);
set_error_handler(function ($n, $m, $f, $l) { if (error_reporting() & $n) throw new ErrorException($m, 0, $n, $f, $l); return false; });
require __DIR__ . '/osf.php';
use OSF\{Channel, FileStore, Key, Link, LoginClient, LoginServer, PdoStore, PlanetToken, Rejected, Meeting, StoragePlanet, Visitor, Space};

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
foreach (json_decode(file_get_contents(__DIR__ . '/../kat/vectors.json'))->tx as $i => $v) ok(OSF\canonical_tx($v->tx) === $v->canonical, "tx $i");
foreach ([['a' => new DateTime()], ['a' => (object) ['b' => 1.5]], ['a' => 2 ** 60], ["a\xff" => 1]] as $i => $v) {
    try { OSF\canonical_tx($v); ok(false, "bad tx $i"); } catch (InvalidArgumentException|JsonException) { ok(true, ''); }
}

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

mkdir("$dir/folder"); file_put_contents("$dir/a", 'x');
$e = null; try { osf_encrypt_file($k, "$dir/a", "$dir/folder"); } catch (OSF\OsfException $e) {}
ok($e !== null && !glob("$dir/.osf-*"), 'a target that cannot be written');
unlink("$dir/a");
rmdir("$dir/folder");
mkdir("$dir/open"); chmod("$dir/open", 0777); $e = null; try { new FileStore("$dir/open"); } catch (OSF\OsfException $e) {}
ok($e !== null || DIRECTORY_SEPARATOR !== '/', 'a store that everybody can write to'); rmdir("$dir/open");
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
        public function put(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): void { if ($kind === 'session' && $this->before) { ($this->before)(); $this->id = $id; } $this->s->put($kind, $id, $val, $ttlMs, $grp); }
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
    ok($go($k2) === null && $hook->id !== null && $st->get('session', $hook->id) === null, "$name key replaced during a login");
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
    $deep = []; for ($i = 0; $i < 100_000; $i++) $deep = [$deep];
    foreach ([['amount' => 1.5], ["x\xff" => 1], ['at' => new DateTime()], 5, 'x', null, $deep, (object) ["\0secret" => 5, 'a' => 1], new class extends stdClass { private int $amount = 5; }] as $bad) ok($v->accept($uk, $bad, $s) === false, "$name not a transaction");
    $tok = null; $see = new class($st) implements OSF\Store {     // what is stored for a session is ASCII: a table may have any character set
        public string $sess = '';
        public function __construct(private OSF\Store $s) {}
        public function put(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): void { if ($kind === 'session') $this->sess = $val; $this->s->put($kind, $id, $val, $ttlMs, $grp); }
        public function add(string $kind, string $id, string $val, ?int $ttlMs = null, string $grp = ''): bool { return $this->s->add($kind, $id, $val, $ttlMs, $grp); }
        public function get(string $kind, string $id): ?string { return $this->s->get($kind, $id); }
        public function take(string $kind, string $id): ?string { return $this->s->take($kind, $id); }
        public function delete(string $kind, string $id): bool { return $this->s->delete($kind, $id); }
        public function deleteGroup(string $kind, string $grp): int { return $this->s->deleteGroup($kind, $grp); }
        public function purge(): int { return $this->s->purge(); }
    };
    $ss = new LoginServer(osf_new_key(), $see);
    $old = bin2hex(random_bytes(32)); $st->put('sess', hash('sha256', $old), '"admin"', 60000);          // written by 0.3.2 for the user "admin" with the quotes
    ok($ss->whoami($old) === null, "$name session of an older version");
    foreach (['홍범도', '123', 'null'] as $u) {
        $c = new LoginClient($u, $ss->enroll($u)); $h = $c->start(); $t = $ss->login($c->answer($ss->challenge($h['user'], $h['nonce'])));
        ok($ss->whoami($t) === $u && preg_match('/^[\x20-\x7e]+$/D', $see->sess) === 1, "$name session of $u");
    }
    $st->put('k', 'a', '1', null, 'g'); $st->put('k', 'a', '2', null, 'h');
    ok($st->get('k', 'a') === '2' && $st->deleteGroup('k', 'g') === 0 && !$st->add('k', 'a', '3') && $st->deleteGroup('k', 'h') === 1 && $st->add('k', 'a', '3', -1) && $st->add('k', 'a', '4') && $st->take('k', 'a') === '4', "$name put, add, groups");
}
foreach ([fn() => Link::connect($k, 'a', 'b', maxRttMs: NAN), fn() => Link::accept($k, 'a', 'b', maxRttMs: -1.0), fn() => Meeting::request($k, 'a', 'b', 'x', idleMs: -1), fn() => Meeting::accept($k, 'a', 'b', ['x'], idleMs: PHP_INT_MAX), fn() => new OSF\TxVerifier($st, -1), fn() => new OSF\TxVerifier($st, PHP_INT_MAX), fn() => new LoginServer($k, $st, sessionTtlMs: PHP_INT_MAX), fn() => Link::connect($k, 'a', 'b', activeMs: PHP_INT_MAX), fn() => Link::accept($k, 'a', 'b', -1)] as $g) { try { $g(); ok(false, 'bad time'); } catch (InvalidArgumentException) { ok(true, ''); } }
$text = new class(osf_sign($k, 'x')) { public function __construct(private string $s) {} public function __toString(): string { return $this->s; } }; ok(osf_verify($k, 'x', $text), 'a text object');
foreach ([null, 5, [], new stdClass, true] as $bad) ok((new OSF\TxVerifier($st))->accept($k, ['a' => 1], $bad) === false && OSF\verify($k, 'x', $bad) === false && osf_verify($k, 'x', $bad) === false, 'a token that is not text');
{   // a directory whose name looks like a pattern
    $fs = new FileStore("$dir/app[1]*"); $fs->put('sess', 'x', '1', null, 'g'); $fs->put('sess', 'y', '1', -1, 'g');
    $other = ['config.json' => '{"db":"x"}', 'list.json' => '[1,2]', 'a-' . str_repeat('0', 64) => '{"0":1}', 'tmp-' . str_repeat('2', 64) => 'x', 'thumb-' . str_repeat('1', 64) => '[255,0,0]', 'tmp-x' => '']; foreach ($other as $file => $c) { file_put_contents("$dir/app[1]*/$file", $c); touch("$dir/app[1]*/$file", 1); }
    for ($i = 0; $i < 2000; $i++) $fs->purge();
    foreach ($other as $file => $c) { ok(@file_get_contents("$dir/app[1]*/$file") === $c, "$file of another program"); @unlink("$dir/app[1]*/$file"); }
    ok(count(scandir("$dir/app[1]*")) === 3 && $fs->deleteGroup('sess', 'g') === 1 && $fs->get('sess', 'x') === null, 'a directory name with [ and *');
}

if (extension_loaded('sodium')) {
    $b = Link::connect($k, 'uav', 'gcs'); $a = Link::accept($k, 'gcs', 'uav');
    for ($m = $b->hello(), $s = $a; $m !== null; $s = $s === $a ? $b : $a) $m = $s->step($m);
    ok($a->channel->session === $b->channel->session, 'link session');
    try { clone $a->channel; ok(false, 'copy of a channel'); } catch (Error) { ok(true, 'no second copy with the same keys'); }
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
    $h = Meeting::request($k, 'b', 'a', 'x', 'd'); $h->start(); [$w] = $meet($k, 'b', 'a', 'x');
    foreach ([$h, $w, (function () { return $this->link; })->call($h), (function () { return $this->ch; })->call($w), PlanetToken::create(Key::parse($k), 'd', 1)] as $i => $o) {
        try { serialize($o); ok(false, "secrets in a file $i"); } catch (OSF\OsfException) { ok(true, ''); }
        ok(!preg_match('/tk|prk|seed|lon/', print_r($o, true)), "secrets on the screen $i");
    }
    ok($times === 3 && $a->act() === 'x' && $b->hear($a->finish('ok')) === 'ok' && !$b->alive(), 'frozen between messages');
    ok(refused(fn() => Meeting::thaw(osf_new_key(), $box)) && refused(fn() => $a->freeze($mk)), 'frozen state is encrypted');
    foreach (['', str_repeat('가', 22), "\xff"] as $act) { try { Meeting::request($k, 'b', 'a', $act); ok(false, 'bad act name'); } catch (InvalidArgumentException) { ok(true, ''); } }
    try { Meeting::request($k, 'b', 'a', 'x')->say('early'); ok(false, 'early'); } catch (OSF\OsfException) { ok(true, ''); }
}
if (extension_loaded('sodium')) {                         // storage planets
    $mem = function (string $s) { $f = fopen('php://temp', 'w+b'); fwrite($f, $s); rewind($f); return $f; };
    $P = StoragePlanet::PIECE; $k = osf_new_key();
    $pack = function (StoragePlanet $p, string $data) use ($mem): string { $o = $mem(''); if ($p->pack($mem($data), $o) !== strlen($data)) throw new Exception('length'); return stream_get_contents($o, null, 0); };
    // Holds a meeting about the file and returns the visitor, both sides and a function that reads one piece.
    $visit = function (StoragePlanet $p, string $file, string $who = 'ET', ?string $key = null) use ($mem, $k): array {
        $v = new Visitor($mem($file)); $b = $v->meeting($key ?? $k, $who, '이순신', idleMs: 5000); $a = $p->meeting($k, '이순신', idleMs: 5000);
        for ($m = $b->start(); ($m = $a->step($m)) !== null;) $m = $b->step($m);
        return [fn(int $i) => $v->read($b, $i, $p->answer($a, $v->ask($b, $i))), $v, $b, $a];
    };
    foreach ([0, 1, $P - 1, $P, $P + 1, 2 * $P + 1234] as $size) {
        $data = $size ? random_bytes($size) : ''; $p = new StoragePlanet($size, 60_000, 'ET'); [$read, $v] = $visit($p, $pack($p, $data));
        ok($v->id === $p->id && $v->pieces === max(1, intdiv($size + $P - 1, $P)) && implode('', array_map($read, range(0, $v->pieces - 1))) === $data, "stored $size");
        foreach ([-1, $v->pieces] as $i) { try { $read($i); ok(false, 'no such piece'); } catch (OutOfRangeException) { ok(true, ''); } }
    }
    $file = $pack($p = new StoragePlanet(strlen($data), 60_000, 'ET'), $data); $S = $P + 16;
    ok(refused(fn() => $visit($p, $file, '김좌진')) && refused(fn() => $visit($p, $file, 'ET', osf_new_key())), 'only the recipient');
    $other = new StoragePlanet(1, 60_000, 'ET');          // the id may be public: another partner of the owner must not get the keys
    foreach ([['김좌진', 'osf.storage', $p->id, 8], ['ET', '열기', $p->id, 8], ['ET', 'osf.storage', $other->id, 8], ['ET', 'osf.storage', $p->id, 7]] as $i => [$who, $act, $id, $len]) {
        [$b, $a] = $meet($k, $who, '이순신', $act, $id); $q = $b->say(str_repeat("\0", $len));
        ok(refused(fn() => $p->answer($a, $q)) && !$a->alive(), "wrong question $i");
    }
    $x = $file; $x[100] = chr(ord($x[100]) ^ 1);
    foreach ([[$x, 0], [substr($file, 0, 24 + 2 * $S), 1], [substr($file, 0, -1), 2], [$file . 'x', 2], [substr($file, 0, 24) . substr($file, 24 + $S, $S) . substr($file, 24, $S) . substr($file, 24 + 2 * $S), 0], [substr($file, 0, 24), 0]] as $i => [$bad, $piece])
        ok(refused(fn() => $visit($p, $bad)[0]($piece)), "damaged file $i");
    foreach (['', substr($file, 0, 23), 'OSFFILE' . "\n" . substr($file, 8)] as $bad) ok(refused(fn() => new Visitor($mem($bad))), 'format');
    $box = $p->save($k); $q = StoragePlanet::load($k, $box); [$read] = $visit($q, $file);
    ok($read(2) === substr($data, 2 * $P) && [$q->size, $q->recipient, $q->born, $q->lifeMs] === [$p->size, 'ET', $p->born, 60_000], 'saved and loaded');
    ok(refused(fn() => StoragePlanet::load(osf_new_key(), $box)), 'loaded with another key');
    $q->end(); ok(refused(fn() => $read(0)) && !$q->alive() && refused(fn() => $q->save($k)), 'ended early');
    $threw = function (callable $f, string $class): bool { try { $f(); return false; } catch (Throwable $e) { return get_class($e) === $class; } };
    ok($threw(fn() => $pack($p, 'x'), OSF\OsfException::class) && $threw(fn() => $pack(new StoragePlanet(3, 1000, 'ET'), 'four'), OSF\OsfException::class) && $threw(fn() => $other->save($k), OSF\OsfException::class), 'loaded once, size, saved only when loaded');
    ok($threw(fn() => clone $other, Error::class), 'no second copy with the same keys');
    $slow = new StoragePlanet(1, 60_000, 'ET'); (new ReflectionProperty($slow, 'end'))->setValue($slow, 0.0); ok(!$slow->alive(), 'the clock was set back during its life');
    foreach ([[-1, 1, 'ET'], [1, 0, 'ET'], [1, 1, ''], [1, 1, 'a|b'], [1, 1, "\xff"], [PHP_INT_MAX, 1, 'ET']] as $args) ok($threw(fn() => new StoragePlanet(...$args), InvalidArgumentException::class), 'bad planet');
    ok($threw(fn() => serialize($p), OSF\OsfException::class) && !str_contains(print_r($p, true), 'seed'), 'the seed stays inside');
    $p = new StoragePlanet(1, 700, 'ET'); [$read] = $visit($p, $pack($p, '1')); $box = $p->save($k); ok($read(0) === '1', 'before the end of its life');
    usleep(800_000); ok(!$p->alive() && refused(fn() => $read(0)) && refused(fn() => StoragePlanet::load($k, $box)), 'gone after its life');
    $s = new Space(100); $p = $s->create(60, 60_000, 'ET'); ok($threw(fn() => $s->create(41, 1000, 'ET'), OSF\OsfException::class) && $s->free() === 40, 'space');
    $p->end(); ok($s->free() === 100 && round((new StoragePlanet(10 ** 14, 1, 'ET'))->radius()) == 28794, 'space given back, radius');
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
