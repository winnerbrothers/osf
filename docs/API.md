# API

Names are the same in every language apart from local style: Python `osf.new_key()`, PHP `osf_new_key()`,
JavaScript `await osf.newKey()`, Rust `Key::generate`, C `osf_new_key`. Keys and results are plain ASCII text, so they fit
in a database column, JSON or a URL.

Whatever is refused raises an exception (`osf.Rejected`, `OSF\Rejected`, `Rejected`); `verify` returns false.

## Keys

A key is text beginning with `osfk_`. Whoever has it has full access.

```python
import osf
key = osf.new_key()
osf.Key.parse(key).fingerprint()                      # short id, safe to show or log

backup = osf.lock_key(key, "a long passphrase")       # only as strong as the passphrase
assert osf.unlock_key(backup, "a long passphrase") == key
```

PHP `osf_lock_key`, `osf_unlock_key`. JavaScript `lockKey`, `unlockKey`; in browsers `await (await osf.Key.parse(key)).save('name')`
and `osf.Key.load('name')` keep the key in a form that scripts can use but not read.

## Encrypt

```python
box = osf.encrypt(key, "salary 5000", aad="row 17")   # aad: context that must match, not secret
assert osf.decrypt_text(key, box, aad="row 17") == "salary 5000"
data = osf.decrypt(key, osf.encrypt(key, b"\x00\x01")) # bytes in, bytes out

open("report.txt", "w").write("quarterly numbers")
osf.encrypt_file(key, "report.txt", "report.osf")     # any size, constant memory
osf.decrypt_file(key, "report.osf", "report-again.txt")
```

```php
$key = osf_new_key();
$box = osf_encrypt($key, 'salary 5000', 'row 17');
assert(osf_decrypt($key, $box, 'row 17') === 'salary 5000');
file_put_contents('report.txt', 'quarterly numbers');
osf_encrypt_file($key, 'report.txt', 'report.osf');
osf_decrypt_file($key, 'report.osf', 'report-again.txt');
```

```js
import * as osf from 'planet-osf'
const key = osf.newKey()
const box = await osf.encrypt(key, 'salary 5000', 'row 17')
console.assert(await osf.decryptText(key, box, 'row 17') === 'salary 5000')
```

The time of encryption is visible in the result. The length of the data is visible too.

## Sign and verify

```python
token = osf.sign(key, "deploy 1.4", purpose="release")
assert osf.verify(key, "deploy 1.4", token, purpose="release")
assert not osf.verify(key, "deploy 1.4", token)                               # other purpose
assert osf.verify(key, "deploy 1.4", token, purpose="release", max_age_ms=60_000)
```

PHP `osf_sign($key, $data, $purpose)`, `osf_verify($key, $data, $token, $purpose, $maxAgeMs)`.
JavaScript `osf.sign(key, data, purpose)`, `osf.verify(key, data, token, { purpose, maxAgeMs })`.

`verify` alone does not stop the same token from being used twice. Use login, `Link` or `TxVerifier` where that matters.

## Login

Four short messages: the client asks, the server answers with its proof, the client checks it and answers with its own
proof, the server opens a session.

```python
SITE = "https://example.com"                          # the address users type
srv = osf.LoginServer(osf.new_key(), "users.db", site=SITE)      # the master key encrypts stored user keys
user_key = srv.enroll("이순신")                        # hand it over once, through https

client = osf.LoginClient("이순신", user_key, SITE)      # on the user's device
m = client.start()
hello = srv.challenge(m["user"], m["nonce"])          # server
answer = client.answer(hello)                          # raises ServerNotAuthentic for a fake server
session = srv.login(answer)                           # None if refused
assert srv.whoami(session) == "이순신"
srv.logout(session)                                   # or logout_everywhere("이순신"), remove("이순신")
new_key = srv.replace_key("이순신")                    # lost device: new key, all sessions end
```

```php
$pdo = new PDO('sqlite:users.db');                    // or MySQL, PostgreSQL
$srv = new OSF\LoginServer(osf_new_key(), new OSF\PdoStore($pdo), site: 'https://example.com');   // or new OSF\FileStore('/var/lib/myapp')
$userKey = $srv->enroll('이순신');

$client = new OSF\LoginClient('이순신', $userKey, 'https://example.com');
$m = $client->start();
$session = $srv->login($client->answer($srv->challenge($m['user'], $m['nonce'])));
assert($srv->whoami($session) === '이순신');
```

In the browser one call does it, given two URLs on your server that call `challenge` and `login`:

    const result = await new osf.LoginClient('이순신', await osf.Key.load('이순신')).login('/challenge', '/login')

Complete sites: `examples/python/web_login.py`, `examples/php/web_login.php`.

- Set `site` on the server. Both proofs then contain the address, and a phishing site that forwards every message to the real
  server is refused. The browser's `login()` adds the address of its URL by itself, so without `site` on the server it fails.
  Do not take `site` from the `Host` header.
- Keep the master key out of the database, for example in an environment variable or an HSM.
- Use https. Put the session token in a cookie marked `HttpOnly; Secure; SameSite=Strict`.
- Limit the request rate per address in your web server; the library does not.
- A lost device means a lost key. Plan how a user proves who they are before you `remove` and `enroll` them again.

## Device link

```python
key = osf.new_key()                                   # already present in both devices
drone = osf.Link.connect(key, me="drone-7", peer="ground")
ground = osf.Link.accept(key, me="ground", peer="drone-7")

m1 = drone.hello()                                    # six messages over UDP, TCP, serial, radio ...
m2 = ground.step(m1)
m3 = drone.step(m2)
m4 = ground.step(m3)
m5 = drone.step(m4)
m6 = ground.step(m5)
drone.step(m6)

frame = ground.channel.seal(b"turn left")             # lost or reordered frames do no harm
assert drone.channel.open(frame) == b"turn left"
```

| Option | Default | Meaning |
|---|---|---|
| `suite` | `X25519MLKEM768` if available, else `X25519` | Both sides must use the same one. Use `suite="X25519"` to talk to PHP, JavaScript, Rust or C. |
| `delta_ms` | 2000 | Oldest frame accepted |
| `active_ms` | 3600000 | Life of the link; afterwards make a new one |
| `max_rtt_ms` | none | Refuse when the round trip is longer, which limits how far away a relay can be |

Clocks need not agree: the link measures the difference. `open` raises `Rejected` with reason `malformed`, `forged`,
`replay`, `stale` or `expired`. Handshake messages must arrive; send again from `hello()` with a new `Link` if one is lost.
Use a link from one thread at a time.

## Commands and link monitoring

```python
from osf.defense import CommandLink, ClockGuard
g = CommandLink(ground.channel)
d = CommandLink(drone.channel, beat_ms=200, lost_after_ms=1500, on_lost="return_home")

v = d.receive(g.command("waypoint", {"lat": 37.5, "lon": 127.0}))
assert v.accepted and v.name == "waypoint" and v.args["lat"] == 37.5

d.receive(g.heartbeat())                              # send one every beat_ms
status = d.status()                                   # .state: ok, degraded, attack, lost   .action: continue or on_lost
assert ClockGuard().check()                           # False after a sudden change of the system clock
```

`status()` reports what the link sees. It cannot tell jamming from an obstacle or a broken antenna: all three are silence.

## Transactions

```python
from osf import coin
tx = {"to": "김좌진", "amount": 500}                     # whole numbers or text, no floats
signed = coin.sign_tx(user_key, tx)
bank = coin.TxVerifier()
assert bank.accept(user_key, tx, signed)
assert not bank.accept(user_key, tx, signed)          # second use refused
```

PHP `OSF\canonical_tx`, `OSF\TxVerifier`; JavaScript `signTx`, `TxVerifier`. The verifier holds the same key, so this suits
a bank and its customer, not a public ledger.

## First key between two devices

No factory, server or "master device" learns the key. Two people compare six digits.

```python
a, b = osf.Pairing("a"), osf.Pairing("b")
m1 = a.start()
m2 = b.reply(m1)
m3 = a.reveal(m2)
m4 = b.finish(m3)
a.complete(m4)
assert a.code == b.code                               # people compare a.code and b.code, by voice for example
key = a.confirm()                                     # b.confirm() returns the same key
```

If nobody compares the digits, an attacker in the middle goes unnoticed. If they do, the attacker succeeds once in a
million attempts.

## Keys in hardware

    from osf.hsm import HsmKey
    master = HsmKey.create("/usr/lib/softhsm/libsofthsm2.so", token="osf", pin="1234", label="login-master")
    srv = osf.LoginServer(master, "users.db", site="https://example.com")

`HsmKey.load(..., key=key)` imports an existing key. Tested with SoftHSM2; vendor devices have not been tested.

## Command line

    osf keygen my.key              osf encrypt my.key photo.jpg photo.osf
    osf keygen --password my.key   osf decrypt my.key photo.osf photo.jpg
    osf attack                     osf sign my.key file      osf verify my.key file TOKEN
