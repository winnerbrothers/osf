<?php
// Working login site: php -S localhost:8422 examples/php/web_login.php  ->  http://localhost:8422
declare(strict_types=1);
require __DIR__ . '/../../php/osf.php';

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$files = ['/' => ['text/html', '/../web/login.html'], '/osf.js' => ['text/javascript', '/../../js/osf.js']];
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    if (!isset($files[$path])) { http_response_code(404); exit; }
    header("content-type: {$files[$path][0]}; charset=utf-8");
    readfile(__DIR__ . $files[$path][1]);
    exit;
}
function reply(int $code, array|stdClass $body): never
{
    http_response_code($code);
    header('content-type: application/json');
    exit(json_encode($body));
}
if (!str_starts_with($_SERVER['CONTENT_TYPE'] ?? '', 'application/json')) reply(415, ['error' => 'json only']);

// Outside the web root. In production set OSF_MASTER_KEY, or use new OSF\PdoStore($pdo) with your database.
$dir = getenv('OSF_DIR') ?: sys_get_temp_dir() . '/osf-login-example';
$store = new OSF\FileStore($dir);
if (!$master = getenv('OSF_MASTER_KEY')) {
    $f = "$dir/master.key";
    if (!is_file($f)) { file_put_contents($f, osf_new_key()); chmod($f, 0600); }
    $master = file_get_contents($f);
}
// The address users type, e.g. https://example.com. It stops a site that relays logins to this server.
$srv = new OSF\LoginServer($master, $store, site: getenv('OSF_SITE') ?: 'http://localhost:8422');
$d = json_decode(file_get_contents('php://input', length: 10000), true);
$sid = $_COOKIE['sid'] ?? null;
$cookie = fn(string $v) => setcookie('sid', $v, ['httponly' => true, 'samesite' => 'Strict', 'path' => '/', 'secure' => !empty($_SERVER['HTTPS'])]);
try {
    switch ($path) {
        case '/enroll':
            if (!is_string($d['user'] ?? null) || $d['user'] === '') reply(400, ['error' => 'bad request']);
            reply(200, ['key' => $srv->enroll($d['user'])]);
        case '/meet':                                           // four calls for one login
            $msg = is_string($d['m'] ?? null) && strlen($d['m']) % 2 === 0 && ctype_xdigit($d['m']) ? hex2bin($d['m']) : reply(400, ['error' => 'bad request']);
            $m = isset($d['id']) ? $srv->resume($d['id']) : $srv->meet($d['user'] ?? null);
            $out = $m->step($msg);
            if ($out !== null) reply(200, ['id' => $srv->hold($m), 'm' => bin2hex($out)]);
            $token = $srv->session($m) ?? reply(401, ['error' => '로그인이 거부되었습니다']);
            $cookie($token);
            reply(200, ['m' => bin2hex($m->finish())]);         // both planets are gone
        case '/me': reply(200, ['user' => $srv->whoami($sid)]);
        case '/logout': $srv->logout($sid); $cookie(''); reply(200, new stdClass());
        default: reply(404, ['error' => 'not found']);
    }
} catch (OSF\AlreadyEnrolled) {
    reply(409, ['error' => '이미 있는 아이디입니다']);
} catch (InvalidArgumentException) {                           // a name with "|" or a line break, or longer than 128 characters
    reply(400, ['error' => '사용할 수 없는 아이디입니다']);
} catch (OSF\Rejected) {
    reply($path === '/meet' ? 401 : 400, ['error' => $path === '/meet' ? '로그인이 거부되었습니다' : 'bad request']);
}
