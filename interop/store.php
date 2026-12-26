<?php // Storage planet, see store.py
declare(strict_types=1);
require __DIR__ . '/../php/osf.php';
use OSF\{StoragePlanet, Visitor};
[, $role, $key, $path] = $argv;
$out = function (string $b): void { fwrite(STDOUT, bin2hex($b) . "\n"); };
$rd = fn(): string => hex2bin(trim(fgets(STDIN)));
$h = hash_init('sha256');
if ($role === 'pack') {
    $data = random_bytes(2_500_000); hash_update($h, $data);
    $in = fopen('php://temp', 'w+b'); fwrite($in, $data); rewind($in);
    $p = new StoragePlanet(strlen($data), 60_000, 'ET');
    $f = fopen($path, 'wb'); $p->pack($in, $f); fclose($f);
    file_put_contents("$path.planet", $p->save($key));
} else {
    if ($role === 'own') {
        $p = StoragePlanet::load($key, file_get_contents("$path.planet")); $m = $p->meeting($key, '이순신');
    } else {
        $v = new Visitor(fopen($path, 'rb')); $m = $v->meeting($key, 'ET', '이순신'); $out($m->start());
    }
    while (!$m->ready()) if (($r = $m->step($rd())) !== null) $out($r);
    if ($role === 'own') for ($i = 0; $i < 3; $i++) $out($p->answer($m, $rd()));
    else for ($i = 0; $i < $v->pieces; $i++) { $out($v->ask($m, $i)); hash_update($h, $v->read($m, $i, $rd())); }
}
fwrite(STDERR, $role === 'own' ? "ok\n" : 'ok ' . hash_final($h) . "\n");
