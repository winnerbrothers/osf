<?php
require __DIR__ . '/../php/osf.php';
[, $role, $key, $me, $peer] = $argv;
$ask = $role === 'request';
$out = function (string $b) { echo bin2hex($b), "\n"; flush(); };
$rd = fn() => hex2bin(trim(fgets(STDIN)));
$need = function (bool $c) { if (!$c) { fwrite(STDERR, "failed\n"); exit(1); } };
$m = $ask ? OSF\Meeting::request($key, $me, $peer, '열기', '문 1') : OSF\Meeting::accept($key, $me, $peer, ['열기']);
if ($ask) $out($m->start());
while (!$m->ready()) { $r = $m->step($rd()); if ($r !== null) $out($r); }
if ($ask) { $out($m->say('하나')); $need($m->hear($rd()) === '둘'); $need($m->hear($rd()) === '완료'); }
else { $need($m->act() === '열기' && $m->data() === '문 1'); $need($m->hear($rd()) === '하나'); $out($m->say('둘')); $out($m->finish('완료')); }
$need(!$m->alive());
fwrite(STDERR, 'ok ' . implode(',', $m->planets()) . "\n");
