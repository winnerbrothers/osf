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

// The master key encrypts all user keys; keep it apart from them. OSF_DIR is a directory outside the web root that only the web server
// can open. With a database use new OSF\PdoStore($pdo) instead of FileStore.
[$dir, $master] = [getenv('OSF_DIR'), getenv('OSF_MASTER_KEY')];
if (!$dir || !$master) {
    if (PHP_SAPI !== 'cli-server') { error_log('set OSF_DIR and OSF_MASTER_KEY'); reply(500, ['error' => 'not configured']); }
    // Only for trying it out with php -S: a directory in /tmp, which must be ours and closed to others.
    $dir = $dir ?: sys_get_temp_dir() . '/osf-login-example-' . get_current_user();
    if (!is_dir($dir)) @mkdir($dir, 0700);
    if (function_exists('posix_geteuid') && (fileperms($dir) & 077 || fileowner($dir) !== posix_geteuid() || is_link($dir))) reply(500, ['error' => "$dir belongs to somebody else"]);
    $f = "$dir/master.key";
    if (!is_file($f)) {                                        // link() fails if another request was first, so there is only one key
        file_put_contents($t = tempnam($dir, 'key'), osf_new_key());
        @link($t, $f);
        unlink($t);
    }
    $master = $master ?: file_get_contents($f);
}
$store = new OSF\FileStore($dir);
// The address users type, e.g. https://example.com. It stops a site that relays logins to this server.
// A real site also needs a limit on the number of requests per address, and its own check of who may sign up.
$site = getenv('OSF_SITE') ?: 'http://localhost:8422';
$srv = new OSF\LoginServer($master, $store, site: $site);
$d = json_decode(file_get_contents('php://input', length: 10000), true);
$sid = $_COOKIE['sid'] ?? null;
$cookie = fn(string $v) => setcookie('sid', $v, ['httponly' => true, 'samesite' => 'Strict', 'path' => '/', 'secure' => str_starts_with($site, 'https:')]);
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
            $srv->logout($sid);                                 // the session this browser had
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
