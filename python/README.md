# OSF — Orbital State Function

Passwordless login, encryption, signed commands and secure device links behind a few simple functions, for
**Python, PHP, JavaScript, Java, C#/.NET, Go, Rust and C**. All of them produce and accept the same data.

**한국어:** [설치 및 사용 안내](https://github.com/winnerbrothers/osf/blob/main/docs/GUIDE.ko.md) · [보안 원리](https://github.com/winnerbrothers/osf/blob/main/docs/WHY-SECURE.ko.md) · [홈페이지와 실시간 시연](https://planet.winnerbrothers.org)

```bash
pip install planet-osf
```
```python
import osf

key = osf.new_key()                                  # secret: keep it like a password
box = osf.encrypt(key, "hello")
assert osf.decrypt_text(key, box) == "hello"

token = osf.sign(key, "pay 100")
assert osf.verify(key, "pay 100", token)
assert not osf.verify(key, "pay 900", token)
```

PHP is one file with no dependencies:

```bash
curl -O https://raw.githubusercontent.com/winnerbrothers/osf/v0.3.2/php/osf.php
```
```php
require 'osf.php';

$key = osf_new_key();
$box = osf_encrypt($key, 'hello');
echo osf_decrypt($key, $box);                        // hello
```

Java: [java/](https://github.com/winnerbrothers/osf/blob/main/java/README.md) · C#: [dotnet/](https://github.com/winnerbrothers/osf/blob/main/dotnet/README.md) · Go: [go/](https://github.com/winnerbrothers/osf/blob/main/go/README.md) · everything else: **[Installation](https://github.com/winnerbrothers/osf/blob/main/docs/INSTALL.md)** · **[API](https://github.com/winnerbrothers/osf/blob/main/docs/API.md)**

## What it does

| Task | Function | Built on |
|---|---|---|
| Encrypt text, data, files | `encrypt` `decrypt` `encrypt_file` | AES-256-GCM |
| Detect any change to data | `sign` `verify` | HMAC-SHA-256 |
| Login without passwords; the server proves itself too | `LoginServer` `LoginClient` | HMAC-SHA-256 challenge–response |
| Encrypted channel between two devices | `Link` | X25519, optionally with ML-KEM-768 |
| Authenticated commands for drones and vehicles; notice jamming and attacks | `osf.defense` | `Link` |
| Transactions that count once | `osf.coin`, `TxVerifier` | `sign` + replay store |
| First key between two devices that never met | `Pairing` | key exchange + 6-digit comparison |
| Key inside an HSM | `osf.hsm` | PKCS#11 |

| | Python | PHP | JavaScript | Java | .NET | Go | Rust | C |
|---|---|---|---|---|---|---|---|---|
| encrypt, decrypt, sign, verify | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| File encryption | ✓ | ✓ | – | ✓ | – | – | – | – |
| Login server and client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | – |
| Device link, X25519 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Device link, X25519 + ML-KEM-768 | ✓ | – | – | – | – | ✓ | – | – |
| Transactions | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – | – |
| Link monitoring, pairing, HSM | ✓ | – | – | – | – | – | – | – |

## What OSF is

A key describes a planet: a point (longitude, latitude, azimuth) and two rotation rates. The state of that planet at time
*t* goes into the derivation of the key used at that instant. In a device link, each side sends the other a freshly made
planet with a new random axis; the other side must predict where it will be. This is the authentication method described
in patent application WO 2025/127469 A1.

OSF **is a protocol, not a new cipher.** The standard algorithms it uses are interchangeable parts. `tools/independence.py`
replaces SHA-256 with SHA3-256 or BLAKE2s, and AES-GCM with ChaCha20-Poly1305, and runs the attack suite again: the results
do not change. With HMAC-SHA-256 alone and no protocol, replay, reflection, reuse for another purpose and a fake server all
succeed. The parts still matter: secrecy and unforgeability rest on them, and the rotation, which is how the protocol
represents time, does not make them stronger. The [specification](https://github.com/winnerbrothers/osf/blob/main/spec/OSF.md) says exactly what is computed.

## What it does not do

- It cannot help once a key is stolen or a device is taken over.
- It cannot stop radio jamming. It notices it, so a vehicle can run its fail-safe.
- It cannot stop someone who relays genuine messages unchanged within the time window.
- `sign` is symmetric: it does not prove to a third party which key holder signed.
- It is **not** a validated cryptographic module (FIPS 140-3, KCMVP), and it has had **no independent security audit**.

Details: [SECURITY.md](https://github.com/winnerbrothers/osf/blob/main/SECURITY.md)

## Check it yourself

```bash
osf attack               # after pip install: runs 12 attacks against your copy
python tools/independence.py   # other hash, other cipher, same protocol
bash tools/check.sh      # from a checkout: Python, PHP, JavaScript, Rust and C with each other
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
| Drone link with loss, attacker and jamming over UDP | `python examples/python/drone_link.py` |
| C | [examples/c/hello.c](https://github.com/winnerbrothers/osf/blob/main/examples/c/hello.c) |

## Licence

Free for noncommercial use under [PolyForm Noncommercial 1.0.0](https://github.com/winnerbrothers/osf/blob/main/LICENSE). Commercial or production use needs a
[separate licence](https://github.com/winnerbrothers/osf/blob/main/LICENSE-COMMERCIAL.md). Patent information: [PATENTS.md](https://github.com/winnerbrothers/osf/blob/main/PATENTS.md).

Winner Brothers Group. Patent applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1. Whether a product falls within a claim is a separate
legal question.
