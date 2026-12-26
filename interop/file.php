<?php
// One side of files.py: file.php enc|dec KEY SOURCE TARGET
require __DIR__ . '/../php/osf.php';
[, $role, $key, $source, $target] = $argv;
$role === 'enc' ? osf_encrypt_file($key, $source, $target) : osf_decrypt_file($key, $source, $target);
