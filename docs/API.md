# API

Names are the same in every language apart from local style: Python `osf.new_key()`, PHP `osf_new_key()`,
JavaScript `await osf.newKey()`, Rust `Key::generate`, C `osf_new_key`. Keys and results are plain ASCII text, so they fit
in a database column, JSON or a URL.

Refused data raises `Rejected` (`OSF\Rejected` in PHP). A server that cannot prove itself raises `ServerNotAuthentic`, a key that is none
`InvalidKey`. All of them are `OsfError` (PHP and Java: `OsfException`). Some functions answer instead of raising: `verify`, `holds` and
`TxVerifier.accept` return false; `login`, `session` and `whoami` return `None` or null. Go returns errors, C negative numbers.

Times are 0 to 2^53-1 milliseconds; the life of a storage planet is at least 1. Python, PHP, JavaScript, Java and .NET refuse other
values when the object is made, with an error of the language (`ValueError`, `InvalidArgumentException`, `TypeError`,
`IllegalArgumentException`, `ArgumentOutOfRangeException`). For no limit on the idle time or the round trip pass `None` or null, in Java
`Double.POSITIVE_INFINITY`. JavaScript takes `Infinity` for every time except the life of a storage planet. Go refuses a `MaxAge` over
100 years when it is used.

The sections **Meeting**, **Storage planet** and **Login with two planets** describe the `main` branch; they are not in the
published package 0.3.2 yet. See [Installation](INSTALL.md).

## Meeting

Two planets for one act. Each side makes one; they meet, the act is carried out, both are destroyed.

```python
import osf
key = osf.new_key()                                   # already registered on both sides
door = osf.Meeting.accept(key, "door", "phone", allowed={"open", "talk"})
phone = osf.Meeting.request(key, "phone", "door", "open", b"room 3")

m, turn = phone.start(), door
while m is not None:                                  # step() returns the next message for the other side
    m = turn.step(m)
    turn = phone if turn is door else door

assert (door.act, door.data) == ("open", b"room 3")
assert door.hear(phone.say("two people")) == b"two people"     # as often as needed, both ways
assert phone.hear(door.finish("opened")) == b"opened"          # last message
assert not door.alive and not phone.alive                      # both planets are gone
```

| | |
|---|---|
| `Meeting.request(key, me, peer, act, data)` | the side that asks; an act has a name of 1 to 64 bytes |
| `Meeting.accept(key, me, peer, allowed)` | the side that is asked; any other act ends the meeting |
| `start()`, `step(message)` | the seven messages; they must arrive in order |
| `ready`, `act`, `data` | the planets have met; what is asked for. On the side that is asked, `ready` also means that the act is allowed. The side that asks learns only from the first message it hears that its act was accepted; a refusal is not reported to it |
| `say(data)`, `hear(message)` | work; lost or reordered messages do no harm |
| `finish(data)` | last message; this side's planets are gone at once, the other's when it arrives |
| `end()` | destroy the planets without telling the other side |
| `alive`, `planets` | whether they still exist; the addresses of the two planets |

| Option | Default | Meaning |
|---|---|---|
| `idle_ms` | 60000 | End after this time without an authentic message from the other side; `None` for no limit |
| `active_ms` | 3600000 | Longest life of the two planets |
| `delta_ms` | 2000 | Oldest message accepted |
| `max_rtt_ms` | none | Refuse a longer round trip, which limits how far away a relay can be |
| `suite` | as for `Link` | `suite="X25519"` to meet a program in another language than Python or Go |

The limits are checked at the next call, not by a timer: ask `alive` from time to time and drop meetings that nobody continues, because until
then the planets stay in memory. The handshake must be finished within 30 seconds. `LoginServer.meet` uses `delta_ms` 5000 and the suite
`X25519`; a session lasts 12 hours unless `LoginServer` is given another time.

Once the planets have met, a forged, altered, repeated or late message raises `Rejected` and does not end the meeting. After the
end every call raises `Rejected("the planets are gone")`. If the last message is lost, one side does not learn the result: put an
identifier in the data of an act that must not be carried out twice.

PHP `OSF\Meeting` with the same methods (`ready()`, `act()`, `data()`, `alive()`, `planets()` are methods). JavaScript `Meeting`:
the methods return promises, options `idleMs`, `activeMs`, `deltaMs`, `maxRttMs`. Java, .NET and Go: see their own pages.
Rust `osf_core::Meeting` with the same names; every call gets the time, and `start` and `step` a random generator, so it also works
without an operating system. C `osf_meeting_request`, `osf_meeting_accept`, `osf_meeting_start`, `osf_meeting_step` and so on:
[osf.h](../rust/include/osf.h), complete program [meeting.c](../examples/c/meeting.c). Both wipe the planets and the keys from memory; copies
made while computing may remain.

A PHP web server forgets everything between two requests. `$state = $m->freeze($master)` returns the encrypted meeting and
`OSF\Meeting::thaw($master, $state)` continues it on the same server; `LoginServer::hold()` and `resume()` do this with your store.
`hold($m, $ttlMs)` keeps it for 30 seconds unless you give another time. `resume()` works once: call `hold()` again after every step, and also
after a `Rejected` once the planets have met, or the meeting is lost.

## Storage planet

Data with a limited life. The size of the planet is its capacity: `radius = (3 · size / 4π)^(1/3)`. The encrypted file may be copied
anywhere; the planet, which holds the secret, stays with its owner and gives out keys only while it lives.

```python
import io
video = b"frame" * 500_000
space = osf.Space(100 * 10**12)                       # 100 TB in all
planet = space.create(len(video), 8 * 3600_000, "ET") # capacity, life of 8 hours, recipient
packed = io.BytesIO()
planet.pack(io.BytesIO(video), packed)                # send this file by any means

visitor = osf.Visitor(packed)                         # on ET's device
ask, answer = visitor.meeting(key, "ET", "이순신"), planet.meeting(key, "이순신")
m, turn = ask.start(), answer
while m is not None:
    m = turn.step(m)
    turn = ask if turn is answer else answer
seen = b"".join(visitor.read(ask, i, planet.answer(answer, visitor.ask(ask, i))) for i in range(visitor.pieces))
assert seen == video

planet.end()                                          # or 8 hours later: pieces that were not opened stay encrypted in every copy
assert not planet.alive
```

| | Make and load the planet | Owner answers | Recipient reads |
|---|---|---|---|
| Python | `StoragePlanet(size, life_ms, to)` `.pack(src, dst)` | `.meeting(key, me)` `.answer(m, msg)` | `Visitor(file)` `.meeting(key, me, owner)` `.ask(m, i)` `.read(m, i, reply)` |
| PHP | `new OSF\StoragePlanet($size, $lifeMs, $to)` `->pack($in, $out)` | `->meeting()` `->answer()` | `new OSF\Visitor($file)` `->ask()` `->read()` |
| JavaScript | `new StoragePlanet(size, lifeMs, to)` `await .pack(blob)` | `.meeting()` `await .answer()` | `await Visitor.open(blob)` `await .ask()` `await .read()` |
| Java | `new StoragePlanet(size, lifeMs, to)` `.pack(in, out)` | `.meeting()` `.answer()` | `Visitor.open(path)` `.ask()` `.read()` |
| C# | `new StoragePlanet(size, lifeMs, to)` `.Pack(source, target)` | `.Meeting()` `.Answer()` | `new Visitor(stream)` `.Ask()` `.Read()` |
| Go | `NewStoragePlanet(size, life, to)` `.Pack(dst, src)` | `.Meeting()` `.Answer()` | `OpenVisitor(file, size)` `.Ask()` `.Read()` |
| Rust | `StoragePlanet::new(size, life_ms, to, now, rng)` `.pack(data, now)` or `.head()` and `.pack_piece()` | `.meeting()` `.answer()` | `Visitor::open(start, len)` `.place(i)` `.ask()` `.read()` |
| C | `osf_storage_new` `_head` `_pack` | `osf_meeting_accept` `osf_storage_answer` | `osf_visitor_open` `_meeting` `_ask` `_read` |

`planet.save(key)` gives encrypted text for a file or a database, and `StoragePlanet.load(key, text)` reads it again, also in another
language, until the life ends. A web site needs this, because the planet must outlive one request. `planet.end()` does not reach saved texts: to end the
planet early, delete all of them too.

- The owner's device must be reachable while the data is read, and its clock decides when the life is over. A clock that shows a
  time more than one second before the creation ends the planet for good.
- What has been read before the end can be kept by the recipient. No software can call back what somebody has seen.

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

Files are written in one format, which every language reads:

| | Encrypt a file | Decrypt a file |
|---|---|---|
| Python | `encrypt_file(key, src, dst)` | `decrypt_file(key, src, dst)` |
| PHP | `osf_encrypt_file($key, $src, $dst)` | `osf_decrypt_file($key, $src, $dst)` |
| JavaScript | `await encryptFile(key, blob)` | `await decryptFile(key, blob)` |
| Java | `Osf.encryptFile(key, source, target)` | `Osf.decryptFile(key, source, target)` |
| C# | `Osf.EncryptFile(key, source, target)` | `Osf.DecryptFile(key, source, target)` |
| Go | `osf.EncryptFile(key, source, target)` | `osf.DecryptFile(key, source, target)` |
| Rust | `FileCipher::encrypt(&key, now, rng)` `.head()` `.chunk(data, last)` | `FileCipher::decrypt(&key, head)` `.chunk(data, last)` |
| C | `osf_file_encrypt` `osf_file_chunk` | `osf_file_decrypt` `osf_file_chunk` |

The target file appears only when the whole source is authentic; otherwise an older target is kept. On Linux and macOS only its owner can read
it; change the mode if other users need it. In JavaScript a file is a `Blob` or `File`; in Node.js `await openAsBlob(path)`
gives one. In Rust and C the program reads and writes the chunks itself, must not take a read error for the end of the file, and must not use the output before the last chunk succeeded.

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

## Login with two planets

Every login has its own two planets. The user's program is the requesting side of a `Meeting`, `LoginServer` the accepting one.

```python
SITE = "https://example.com"                          # the address users type; it is the server's name in the meeting
srv = osf.LoginServer(osf.new_key(), site=SITE)       # the master key encrypts stored user keys
user_key = srv.enroll("이순신")                        # hand it over once, through https

user = osf.Meeting.request(user_key, "이순신", SITE, "login", suite="X25519")      # on the user's device
m = user.start()
met = srv.meet("이순신")                               # server: names nobody has are refused like a wrong key
while not met.ready:
    m = met.step(m)
    if m is not None:
        m = user.step(m)

session = srv.session(met)                            # None if the key was replaced meanwhile
user.hear(met.finish())                               # both planets are gone
assert srv.whoami(session) == "이순신"
```

For other acts pass their names: `met = srv.meet(user, {"transfer"})`. **Call `srv.holds(met)` for every act, in the same lock or
database transaction that carries it out.** It is false when the key was replaced or the user removed after the meeting began; without
it, whoever has the old key can finish an act begun before the change. If your server can delete a user and give the name to somebody
else, remember the user's own number when the meeting begins and compare that too.

The last answer can be lost. Give an act that must not happen twice (a payment) a number in its data, record the result under this
number together with the booking, and answer a repetition with the recorded result.

In Java `server.meet(user)`, in .NET `server.MeetAsync(user)` (package PlanetOsf.Link), in Go `server.Meet(user, "login")`, each with
`holds` and `session`: see their own pages.

Each message is one HTTP request, so the server keeps the meeting between them: a dictionary in a process that keeps running,
`hold()` and `resume()` in PHP. In the browser:

    const m = osf.Meeting.request(await osf.Key.load(user), user, location.origin, 'login', '', { deltaMs: 5000 })
    let out = await m.start(), id
    while (true) {
      const r = await post('/meet', { user, id, m: osf.toHex(out) }); id = r.id      // your function
      if (m.ready) { await m.hear(osf.fromHex(r.m)); break }
      out = await m.step(osf.fromHex(r.m))                     // refuses a server without this user's key
    }

Complete sites in Python, PHP, Node.js, Java, Go and C#: see [Examples](../README.md#examples). The browser needs X25519 in WebCrypto
(Chrome 133, Safari 17, Firefox 130 or later).

## Login with the registered planet

The same purpose with two round trips less and no state between the calls except in the database. It uses the registered planet and
fresh random numbers instead of two new planets. Four short messages: the client asks, the server answers with its proof, the client checks it and answers with its own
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

If an administrator can remove a user at the same moment as the user replaces the key, run both under one lock or in one transaction of
your application. Otherwise the replacement can win and the user exists again. In Go one `LoginServer` does this by itself, but not two processes.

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

For both kinds of login:

- Set `site` on the server. Both proofs then contain the address, and a phishing site that forwards every message to the real
  server is refused. The browser's `login()` adds the address of its URL by itself, so without `site` on the server it fails.
  Do not take `site` from the `Host` header.
- Keep the master key out of the database, for example in an environment variable or an HSM.
- Use https. Put the session token in a cookie marked `HttpOnly; Secure; SameSite=Strict`.
- Limit the request rate per address in your web server; the library does not.
- `enroll` accepts every text without `|` and line breaks, up to 128 characters. Names that look the same can still be different names, for
  example with an invisible character. Decide at sign-up which characters you allow, and normalise names (NFC).
- Behind a proxy that ends TLS, set the `Secure` flag of the cookie from your configuration: your program itself sees only http.
- A lost device means a lost key. Plan how a user proves who they are before you `remove` and `enroll` them again.

## Device link

The channel under `Meeting`, for devices that stay connected and exchange commands. Its two planets last until the link expires.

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
| `suite` | `X25519MLKEM768` if available, else `X25519` | Both sides must use the same one. Use `suite="X25519"` to talk to PHP, JavaScript, Java, .NET, Rust or C. |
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

PHP `osf_sign($key, OSF\canonical_tx($tx), 'tx')` and `new OSF\TxVerifier($store)`; JavaScript `signTx`, `TxVerifier`. A transaction is accepted for 60 seconds after signing
unless you set another age. The verifier holds the same key, so this suits
a bank and its customer, not a public ledger.

What may be signed: objects with text names, lists, text, whole numbers up to 2^53-1, booleans and null. Everything else is refused when you
sign, and `accept` answers false. In PHP decode JSON from outside with `json_decode($s)`, not `json_decode($s, true)`: as arrays, `{}` and
`[]` are the same. In Python pass `dict`, `list` and `tuple` themselves, not subclasses such as form data. In .NET pass anonymous objects, dictionaries, lists or nodes
of System.Text.Json; tuples, objects of your own classes, `NameValueCollection`,
XML and the types of Newtonsoft.Json are refused.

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
million attempts. Make a `Pairing` only when a person asks for it, never automatically for every incoming message, and show each attempt that
did not finish: the attacker knows the digits of an attempt first and could otherwise break it off and try again until they match. An attempt
ends after two minutes.

## Keys in hardware

    from osf.hsm import HsmKey
    device = "/usr/lib/softhsm/libsofthsm2.so"
    master = HsmKey.create(device, token="osf", pin="1234", label="login-master")     # once
    master = HsmKey.find(device, token="osf", pin="1234", label="login-master")       # at every later start
    srv = osf.LoginServer(master, "users.db", site="https://example.com")

`HsmKey.load(..., key=key)` imports an existing key. `create` and `load` refuse a label that exists. Tested with SoftHSM2; vendor devices have not been tested.

## Command line

    osf keygen my.key              osf encrypt my.key photo.jpg photo.osf
    osf keygen --password my.key   osf decrypt my.key photo.osf photo.jpg
    osf attack                     osf sign my.key file      osf verify my.key file TOKEN
