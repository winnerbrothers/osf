<?php
require __DIR__ . '/../php/osf.php';
set_error_handler(function ($n, $m) { throw new ErrorException($m); });
$d = json_decode(file_get_contents($argv[1]), true);
foreach ($d['cases'] as [$f, $s]) {
    try {
        $r = match ($f) { 'verify' => osf_verify($d['key'], 'x', $s), 'decrypt' => osf_decrypt($d['key'], $s) !== null,
            'key' => (bool) OSF\Key::parse($s), 'token' => (bool) OSF\PlanetToken::parse($s) };
    } catch (OSF\OsfException) { $r = false; }
    echo $r ? '1' : '0';
}
