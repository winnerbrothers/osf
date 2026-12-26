<?php
require __DIR__ . '/../php/osf.php';
$a = json_decode($argv[1], true); $f = array_shift($a);
if ($f === 'answer') {                       // fixed client nonce, so set it through reflection (test only)
    [$user, $k, $n, $h] = $a; $c = new OSF\LoginClient($user, $k, 'https://example.com');
    (new ReflectionProperty($c, 'cn'))->setValue($c, $n); $r = $c->answer($h);
} else $r = ['encrypt' => 'osf_encrypt', 'decrypt' => 'osf_decrypt', 'sign' => 'osf_sign', 'verify' => 'osf_verify', 'lock' => 'osf_lock_key', 'unlock' => 'osf_unlock_key'][$f](...$a);
echo json_encode($r);
