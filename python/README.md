# OSF — Orbital State Function

**Two planets for every act.** Whenever two parties do something together (log in, open a door, transfer money, talk for half an
hour), each side makes a new planet with a random axis, direction and speed. Each must predict where the other's planet is.
If both predictions are right, the two planets form an encrypted channel, the act is carried out, and both are destroyed.
The next act has two other planets.

For **Python, PHP, JavaScript, Java, C#/.NET, Go, Rust and C**, with the same formats everywhere.

**한국어:** [설치 및 사용 안내](https://github.com/winnerbrothers/osf/blob/main/docs/GUIDE.ko.md) · [보안 원리](https://github.com/winnerbrothers/osf/blob/main/docs/WHY-SECURE.ko.md) · [홈페이지와 실시간 시연](https://planet.winnerbrothers.org)

```bash
pip install --force-reinstall "git+https://github.com/winnerbrothers/osf#subdirectory=python"
```
```python
import osf

key = osf.new_key()                                          # registered once on both sides
door  = osf.Meeting.accept(key, "door", "phone", {"open"})    # the acts this side allows
phone = osf.Meeting.request(key, "phone", "door", "open")

message, turn = phone.start(), door                          # seven short messages over any network
while message is not None:
    message = turn.step(message)
    turn = phone if turn is door else door

assert phone.planets == door.planets                         # the two planets of this act
result = phone.hear(door.finish(b"opened"))                  # the last message
assert result == b"opened" and not phone.alive and not door.alive
```

> **Installing `Meeting` and `StoragePlanet`.** They are in the `main` branch and not yet in the published package 0.3.2.
> Python: `pip install --force-reinstall "git+https://github.com/winnerbrothers/osf#subdirectory=python"`. Other languages: use `main` instead of
> the tag `v0.3.2`. Everything else on this page is in both.

## One use is one act

| Purpose | Life of the two planets | Function |
|---|---|---|
| Login, transfer, opening a door | one request and one answer | `Meeting`, `finish()` at once |
| A conversation, a control session | from the first message to the last, for example 30 minutes | `Meeting`, `say()` and `hear()` |
| A file that expires | set by the owner, for example 8 hours; its size is the capacity | `StoragePlanet` |

Someone who records everything cannot use it for another act: the two planets it belonged to no longer exist, and the one-time
secrets behind the keys are gone from both devices. Someone who guesses gets one attempt per message, against a planet that has
turned on by the next attempt and is destroyed when the act ends.

## What it does

| Task | Function | Built on |
|---|---|---|
| **One act between two parties, with two planets made for it** | `Meeting` | six messages in the order of claim 9 of WO 2025/127469 A1 (in the author's opinion), X25519, AES-256-GCM |
| Login without passwords; the server proves itself too | `LoginServer.meet` with `Meeting`, or `LoginServer` with `LoginClient` | `Meeting`, or a challenge–response with the registered planet |
| Data with a limited life and a set capacity | `StoragePlanet` `Visitor` `Space` (`Space` not in Rust and C) | `Meeting`, AES-256-GCM |
| Longer-lived channel between two devices (one hour unless set otherwise) | `Link` | the same six messages |
| Authenticated commands for drones and vehicles; notice jamming and attacks | `osf.defense` | `Link` |
| Encrypt text, data, files | `encrypt` `decrypt` `encrypt_file` | AES-256-GCM |
| Detect any change to data | `sign` `verify` | HMAC-SHA-256 |
| Transactions that count once | `osf.coin`, `TxVerifier` | `sign` + replay store |
| First key between two devices that never met | `Pairing` | key exchange + 6-digit comparison |
| Key inside an HSM | `osf.hsm` | PKCS#11 |

| | Python | PHP | JavaScript | Java | .NET | Go | Rust | C |
|---|---|---|---|---|---|---|---|---|
| Meeting | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Login server: two planets per login | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | – |
| Storage planet | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Login server and client: registered planet | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | – |
| Device link, X25519 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Device link, X25519 + ML-KEM-768 | ✓ | – | – | – | – | ✓ | – | – |
| encrypt, decrypt, sign, verify | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| File encryption | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Transactions | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | – |
| Link monitoring, pairing, HSM | ✓ | – | – | – | – | – | – | – |

## Encryption and signatures

```python
box = osf.encrypt(key, "hello")
assert osf.decrypt_text(key, box) == "hello"

token = osf.sign(key, "pay 100")
assert osf.verify(key, "pay 100", token)
assert not osf.verify(key, "pay 900", token)
```

PHP is one file with no dependencies:

```bash
curl -O https://raw.githubusercontent.com/winnerbrothers/osf/main/php/osf.php
```
```php
require 'osf.php';

$key = osf_new_key();
$box = osf_encrypt($key, 'hello');
echo osf_decrypt($key, $box);                        // hello
```

Java: [java/](https://github.com/winnerbrothers/osf/blob/main/java/README.md) · C#: [dotnet/](https://github.com/winnerbrothers/osf/blob/main/dotnet/README.md) · Go: [go/](https://github.com/winnerbrothers/osf/blob/main/go/README.md) · everything else: **[Installation](https://github.com/winnerbrothers/osf/blob/main/docs/INSTALL.md)** · **[API](https://github.com/winnerbrothers/osf/blob/main/docs/API.md)**

## How it works

A planet is a point (longitude, latitude, azimuth) and two rotation rates, 64 bits each. The two sides share a registered key,
which identifies them and protects the exchange. The planets that do the work are new for every act: axis, rates and azimuth
come from the random generator of the operating system, so they cannot be computed from the registered key. For an act:

1. The requester asks. 2. The accepting side sends a new planet. 3. The requester sends the position it predicts for a given time.
4. The accepting side compares and allows the connection. 5. and 6. The same in the other direction. 7. The act.

In the author's opinion the order of steps 1 to 6 follows claim 9 of patent application WO 2025/127469 A1; the key exchange and the
encryption are additions. Position, axis and rates of both planets, together with a
one-time key exchange, give the keys of the channel. Every frame has a key of its own, taken from the state of the sender's planet
at that time.

OSF **is a protocol, not a new cipher.** The standard algorithms it uses are interchangeable parts. `tools/independence.py`
replaces SHA-256 with SHA3-256 or BLAKE2s, and AES-GCM with ChaCha20-Poly1305, and runs the attack suite again: the results
do not change. With HMAC-SHA-256 alone and no protocol, replay, reflection, reuse for another purpose and a fake server all
succeed. The parts still matter: secrecy and unforgeability rest on them, and the rotation, which is how the protocol
represents time, does not make them stronger. The [specification](https://github.com/winnerbrothers/osf/blob/main/spec/OSF.md) says exactly what is computed.

The logic of the meeting and of the login is **machine-checked** with ProVerif for any number of simultaneous sessions: an act is
carried out only as requested and once, and its data stay secret even if the registered key leaks later. [`formal/`](https://github.com/winnerbrothers/osf/blob/main/formal/README.md) has the models, what
each part contributes, and what they do not cover.

## What it does not do

- It cannot help once a registered key is stolen or a device is taken over: the thief can start new meetings under that name.
  Recorded earlier meetings stay closed.
- A storage planet ends on its owner's device. The owner must be reachable while the data is read, and what the recipient has
  already read or copied cannot be called back.
- It cannot stop radio jamming. It notices it, so a vehicle can run its fail-safe.
- It cannot stop someone who relays genuine messages unchanged within the time window.
- `sign` is symmetric: it does not prove to a third party which key holder signed.
- It is **not** a validated cryptographic module (FIPS 140-3, KCMVP), and it has had **no independent security audit**.

Details: [SECURITY.md](https://github.com/winnerbrothers/osf/blob/main/SECURITY.md)

## Check it yourself

```bash
osf attack               # after pip install: runs 12 attacks against your copy
python tools/independence.py   # other hash, other cipher, same protocol
PROVERIF=/path/to/proverif formal/run.sh   # the machine-checked models
bash tools/check.sh      # from a checkout: Python, PHP, JavaScript, Rust and C with each other
python tools/acts.py quick     # the measurements of the paper: acts, attacks, cost
python tools/measure.py 2      # the measurements of the paper: tags, login, link, frames
```

`tools/check.sh` compares every language with the same [known answers](https://github.com/winnerbrothers/osf/blob/main/kat/vectors.json), connects every pair of languages
over live links, and feeds 4,000 damaged inputs to four implementations, which must all agree on what to refuse. Java, .NET
and Go run the same known answers, links and damaged inputs against Python, PHP and JavaScript with `java/test.sh`,
`dotnet/tests/run.sh` and `go test ./...`. All of it runs in [CI](https://github.com/winnerbrothers/osf/blob/main/.github/workflows/ci.yml).

## Examples

| | |
|---|---|
| Login website in Python | `python examples/python/web_login.py` → http://localhost:8421 |
| The same in PHP | `php -S localhost:8422 examples/php/web_login.php` → http://localhost:8422 |
| in Node.js | `node examples/node/web_login.mjs` → http://localhost:8423 |
| in Java | `javac -d build/java $(find java/src/main -name '*.java') && java -cp build/java examples/java/WebLogin.java` → http://localhost:8424 |
| in Go | `cd go && go run ./examples/weblogin` → http://localhost:8425 |
| in C# | `dotnet run --project examples/dotnet/WebLogin` → http://localhost:8426 |
| Drone link with loss, attacker and jamming over UDP | `python examples/python/drone_link.py` |
| C | [examples/c/hello.c](https://github.com/winnerbrothers/osf/blob/main/examples/c/hello.c) · [examples/c/meeting.c](https://github.com/winnerbrothers/osf/blob/main/examples/c/meeting.c) |

## Licence

Free for noncommercial use under [PolyForm Noncommercial 1.0.0](https://github.com/winnerbrothers/osf/blob/main/LICENSE). Commercial or production use needs a
[separate licence](https://github.com/winnerbrothers/osf/blob/main/LICENSE-COMMERCIAL.md). Patent information: [PATENTS.md](https://github.com/winnerbrothers/osf/blob/main/PATENTS.md).

Winner Brothers Group. Patent applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1. Whether a product falls within a claim is a separate
legal question.
