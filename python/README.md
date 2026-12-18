# planet-osf

**OSF (Orbital State Function)** — a time-synchronized mutual-authentication
protocol, built on SHA-256 / HMAC-SHA-256, that you can call in one line, like `md5()`.

```bash
pip install planet-osf
```

```python
import osf, time

K = osf.keygen(int(time.time() * 1000))
t = int(time.time() * 1000)

tag = osf.tag(K, t, "challenge-abc")            # OSF-CANON v2 (recommended)
old = osf.state_hash(K, t, nonce="challenge-abc")  # v1, byte-compatible with deployed systems
```

**What this is:** a time-synchronized **mutual authentication protocol** built on
SHA-256 / HMAC-SHA-256 / ECDH. It is not a cipher and not a new cryptographic
primitive — it introduces no new hardness assumption, and its security reduces jointly
to hash one-wayness and key entropy. The contribution is protocol-level: mutual
authentication, continuous time with an environment-adaptive window Δ
(100 µs – 500 ms), and serverless P2P operation. `K` is a long-term shared secret,
exchanged once at setup (symmetric, like a TOTP seed); after setup only tags are
transmitted. The verifier holds `K` (the registration record *is* `K`), so protect
the record store — HSM / enclave recommended. v2 (HMAC-SHA-256) is the recommended
construction. HMAC-SHA-256 is an approved algorithm under FIPS 140-3 and on the
KCMVP list; this library is not a validated module.

## Use-cases (one-line wrappers)

```python
from osf import login, messaging, coin, defense

# passwordless login (challenge/response)
ch    = login.login_challenge(now)
proof = login.login_prove(K, ch, now)
ok    = login.login_verify(K, ch, proof, now)

# transaction signing
sig = coin.sign_tx(K, {"from": "a", "to": "b", "amount": 42}, now)
coin.verify_tx(K, tx, sig, now)

# on-device weapon/UAV command auth (env-adaptive Δ, replay + clock-spoof reject)
defense.command_sign(session_key, "RTL", sender_state_hash, nonce, ts, cmd_id)

# forward-secret sealed channel (needs `pip install planet-osf[messaging]`)
token = messaging.seal(session_key, b"secret")
```

## "Try to break it"

```python
import osf
for r in osf.attack.run_all():
    print(r["attack"], "broke_osf =", r["broke_osf"])   # all False
```

Forgery, replay, MITM, state-recovery, and brute-force are all mounted and all
fail. This is the empirical half of the security argument; the analytic half is
a conditional reduction to SHA-256 / HMAC-SHA-256 (forgery resistance ≈ min(λ, w),
λ ≈ 159 bits assuming that state min-entropy; ROM for v1, standard PRF assumption
for v2). Under Grover the authentication core gives ≈79 bits (below NIST
Category 1). The forward-secrecy layer (ECDH P-256) is classical, not
post-quantum — pair with ML-KEM for that. Δ is a freshness window, not a distance
bound: OSF alone does not prevent a real-time relay within Δ.

`planet-osf` is the pure-Python reference implementation of **OSF-CANON v1**,
byte-identical to the Rust core (`osf-core`), the PHP extension, and the
PyO3-accelerated wheel — all gated on one shared KAT.

## License — dual

- **Noncommercial** free under **PolyForm Noncommercial 1.0.0**.
- **Commercial / production** requires a separate commercial license (software
  copyright and, to the extent applicable, rights under WO 2025/127469 A1 /
  KR 10-2725544 B1). OSF is an implementation building on the
  rotation-state-prediction authentication method described in WO 2025/127469;
  whether a specific implementation falls within the claims is a separate legal
  question. Contact: official@winnerbrothers.org

> Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon,
> CHOI Jong Wook, NOH Taegyeong · Patent application: PCT WO 2025/127469 A1;
> KR 10-2725544 B1.
