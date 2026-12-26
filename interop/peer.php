<?php
require __DIR__ . '/../php/osf.php';
[, $role, $key, $me, $peer] = $argv;
$out = function (string $b) { echo bin2hex($b), "\n"; flush(); };
$rd = fn() => hex2bin(trim(fgets(STDIN)));
$l = OSF\Link::$role($key, $me, $peer);
if ($role === 'connect') $out($l->hello());
while ($l->channel === null) { $m = $l->step($rd()); if ($m !== null) $out($m); }
for ($i = 0; $i < 5; $i++) { $out($l->channel->seal("$me:$i")); if ($l->channel->open($rd()) !== "$peer:$i") exit(1); }
fwrite(STDERR, 'ok ' . $l->channel->session . "\n");
