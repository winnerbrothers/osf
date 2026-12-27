# OSF specification

Sections 1 to 9 describe package 0.3.1 and later. Meetings (section 10, and login by meeting) and storage planets (section 11) are in
the `main` branch and not yet in a package.

OSF is a protocol over approved, standard algorithms: HMAC-SHA-256 (FIPS 198-1), SHA-256 (FIPS 180-4),
HKDF (RFC 5869), AES-256-GCM (SP 800-38D), X25519 (RFC 7748) and, optionally, ML-KEM-768 (FIPS 203).
It introduces **no new cryptographic primitive** and this library is **not a validated module**.

## 0. What changed from packages 0.1.0 to 0.3.0

| 0.1.0 to 0.3.0 | 0.3.1 and later |
|---|---|
| State computed in floating point (quaternion). `sin`/`cos` differ in the last bit between platforms: we measured 3 mismatches in 20,000 tags (0.015 %) between Windows and Linux builds, i.e. rare false rejects. | Integer arithmetic modulo 2^64. No floating point in any interoperable step. |
| Key strength limited by the state's min-entropy (≈159 bits, conditional estimate). | 256-bit uniform seed. Bound follows from the PRF property of HMAC-SHA-256 with a uniform key. |
| One leaked raw state is close to a key compromise. | A leaked state or per-instant key `k_t` reveals neither the seed nor any other `k_t'` (PRF). |
| K must sit in application memory. | The seed is only ever used as an HMAC-SHA-256 key, so it can stay inside an HSM (PKCS#11 `CKM_SHA256_HMAC`) or a non-extractable WebCrypto key. |

Honest remark: the rotation is an *input to key derivation*. It does not add strength to HMAC; it is how this
protocol represents time. Security comes from HMAC-SHA-256 and the secrecy of the seed.

## 1. Notation

`‖` concatenation; strings are UTF-8; `dec(x)` decimal integer without leading zeros; `hex` lowercase;
`b64u` base64url without padding; `u64(b)` big-endian unsigned; `MAC(k, m)` = HMAC-SHA-256.
All state arithmetic is modulo 2^64. An angle `a` is the fraction `a / 2^64` of a full turn. Times are integer
Unix milliseconds `0 ≤ t < 2^53`.

## 2. Key

    key  = (t0, seed)        seed: 32 uniform bytes from a CSPRNG;  t0: creation time
    text = "osfk_" ‖ b64u( u64be(t0) ‖ seed )          (59 characters)

`text` is the secret. Every operation below uses `seed` only as an HMAC key.

    fingerprint = first 16 hex characters of MAC(seed, "OSF|fingerprint")          (public short id)

## 3. Planet and state

For a device label `dev` (empty string for tags and data encryption):

    P = MAC(seed, "OSF|planet|position|" ‖ dec(t0) ‖ "|" ‖ dev)   lon0,lat0,az0 = u64 of bytes 0-7, 8-15, 16-23
    R = MAC(seed, "OSF|planet|rotation|" ‖ dec(t0) ‖ "|" ‖ dev)   wh = u64(0-7) | 1,  wv = u64(8-15) | 1

`lon`, `lat`, `az` are the longitude, latitude and azimuth phases of the chosen point; `wh`, `wv` are the
horizontal and vertical rotation conditions in 2^-64 turns per millisecond (odd, so each phase has period 2^64 ms).

    dt = t - t0
    lon(t) = lon0 + wh·dt      lat(t) = lat0 + wv·dt      az(t) = az0          (mod 2^64)

    S(t) = "OSF|state|" ‖ dec(t) ‖ "|" ‖ hex16(lon) ‖ "|" ‖ hex16(lat) ‖ "|" ‖ hex16(az)
    k_t  = MAC(seed, S(t))

## 4. Tag

    tag(key, t, nonce, domain, aad) = MAC(k_t, "OSF|tag|" ‖ domain ‖ "|" ‖ dec(t) ‖ "|" ‖ nonce ‖ "|" ‖ aad)

`domain` matches `[a-z0-9_-]{1,32}`, `nonce` matches `[A-Za-z0-9_-]{0,128}`; `aad` is the final field and may
contain anything. The encoding is therefore injective. Output: 64 hex characters. Comparison is constant-time.

## 5. Signed data (`sign` / `verify`) — symmetric authenticator, not a public-key signature

    token = "osfs." ‖ dec(t) ‖ "." ‖ nonce ‖ "." ‖ tag(key, t, nonce, purpose, hex(SHA-256(data)))

Verifiers hold the same key, so this gives integrity and origin between key holders, **not non-repudiation**. With a maximum age, a time up to 1 s in the future is tolerated.

Transactions: `data` is the JSON text with object keys sorted by code point, no spaces, and only integers of magnitude
below 2^53, strings, booleans, null, arrays and objects; `purpose = "tx"`. The verifier stores each accepted token until
its maximum age has passed and accepts it once.

## 6. Data encryption (`encrypt` / `decrypt`)

    salt: 16 random bytes,  iv: 12 random bytes
    head = "osfe." ‖ dec(t) ‖ "." ‖ b64u(salt)
    ek   = MAC(k_t, "OSF|enc|" ‖ hex(salt))
    out  = head ‖ "." ‖ b64u( iv ‖ AES-256-GCM(ek, iv, plaintext, aad = head ‖ "|" ‖ aad) )

Files (`OSFFILE\n` ‖ u64be(t) ‖ salt ‖ chunks): 64 KiB plaintext chunks,
`iv = 0x000000 ‖ u64be(i) ‖ last`, `last = 1` only on the final chunk (truncation and reordering are detected),
aad = the 32-byte header, `ek = MAC(k_t, "OSF|file|" ‖ hex(salt))`.

## 7. Password-wrapped keys

    wk  = PBKDF2-HMAC-SHA-256(password, salt16, 600000, 32)
    out = "osfl.600000." ‖ b64u(salt) ‖ "." ‖ b64u( iv ‖ AES-256-GCM(wk, iv, text, aad = "osfl.600000." ‖ b64u(salt)) )

## 8. Mutual login

`u = hex(SHA-256(username))`. One shared key per user. `site` is the address the user connects to, as browsers write an
origin: lower-case scheme and host, the port only if it is not the default, e.g. `https://example.com`.

1. C → S: username, `cn` (32 random bytes, hex)
2. S → C: `id`, `sn`, `ts`, `sp = tag(key, ts, sn, "login-s", u|id|cn|site)`
3. C verifies `sp` **before** answering, then C → S: `id`, `tc`, `ct = tag(key, tc, cn, "login-c", u|id|sn|site)`,
   where `tc = ts + elapsed` measured on the client, so the client's wall clock is irrelevant.
4. S consumes `id` atomically (single use, TTL 60 s), checks `tc ≥ ts` and `0 ≤ now - tc ≤ Δ` with 1 s tolerance, verifies `ct`.

The server uses its configured address, never the `Host` header. The client uses the address it is really connected to, never
a value sent by the server. If another site relays the messages in real time, the two values differ and the client stops at
step 3. Without a configured site both sides use the empty string and such a relay succeeds. The binding relies on HTTPS to
tell the client which address it is connected to.

JSON fields: 1 `{user, nonce: cn}`; 2 `{id, nonce: sn, time: ts, proof: sp}`; 3 `{id, time: tc, tag: ct}`.

For unknown users the server answers with a proof under a dummy key with `t0 = 0` and `seed = MAC(master, "dummy|" ‖ username)`.
Stored user keys are `encrypt(master, text, aad = "user|" ‖ username)`.

A login can also be a meeting (section 10) with the username and `site` as the two identifiers and the act `login`. User names
therefore have 1 to 128 characters without `|` and line breaks and differ from `site`. **For every act, not only a login, the
server checks in one step with carrying it out that the user is still registered with the key the meeting was held with.**
Otherwise an act begun with an old key could be completed after the key was replaced.

## 9. Link — secure channel between two devices

Parties: **A** (first terminal) and **B** (second terminal, which requests the connection), with identifiers
`a ≠ b`, sharing one pair key. Six messages; in the view of the applicant their numbering follows independent claim 9 of WO 2025/127469 A1.

| # | direction | content | claim 9 step |
|---|---|---|---|
| 1 | B → A | connection request: suite, a, b, `nb`, `tb`, ephemeral public key(s), tag | (a) request |
| 2 | A → B | A's **planet token** made for this connection: new random axis, new random rotation conditions; sealed {token address, current time, current position, current rotation conditions} | (a) transmit |
| 3 | B → A | sealed {t2, hash of the *predicted* state of token 1 at t2} | (b) prediction |
| 4 | A → B | A compares with its reference state; on match, sealed connection request | (b) compare, request |
| 5 | B → A | sealed information of B's planet token | (c) second token |
| 6 | A → B | sealed {t2', hash of the predicted state of token 2}; B compares; channel opens | (c) predict, confirm |

Whether a given product falls within a patent claim is a legal question; this table states what the code does.

    m1   = "1|" suite "|" a "|" b "|" nb "|" dec(tb) "|" hex(pkB)      sent with  tag(key, tb, nb, "link1", hex(SHA-256(m1)))
    m2   = "1|" na "|" dec(ta) "|" hex(pkA)
    th   = SHA-256(m1 ‖ "\n" ‖ m2)
    psk  = MAC(seed, "OSF|link|" ‖ hex(th))
    ikm  = X25519 [ ‖ ML-KEM-768 shared secret ]
    prk  = HKDF-Extract(salt = psk, ikm)
    hsA, hsB = HKDF-Expand(prk, "osf hs a>b" ‖ th, 32), HKDF-Expand(prk, "osf hs b>a" ‖ th, 32)

Messages 2-6 are AES-256-GCM boxes under hsA/hsB, iv = u96(message number), aad = th.
Suites: `X25519` (pk = 32 bytes) and `X25519MLKEM768` (pkB = x25519 ‖ ek 1184 bytes, pkA = x25519 ‖ ct 1088 bytes).

Token information string: `T = addr|t1|lon|lat|az|wh|wv` (phases hex16), `addr = hex(SHA-256("OSF|addr|" t1 "|" lon "|" lat "|" az))`.
Prediction: `H = hex(SHA-256("OSF|pred|" addr "|" t2 "|" lon(t2) "|" lat(t2) "|" az))`.

    th'  = SHA-256(th ‖ SHA-256(T1) ‖ SHA-256(T2))
    kA, kB = HKDF-Expand(prk, "osf ch a>b" ‖ th', 32), HKDF-Expand(prk, "osf ch b>a" ‖ th', 32)

Plaintexts: message 2 `T1`; 3 `t2|H1(t2)`; 4 `connect|` ‖ dec(A's time); 5 `T2`; 6 `t2'|H2(t2')`. Messages 3-6 are the lower-case
hex of the box; 1 and 2 are JSON objects `{"m", "tag"}` and `{"m", "box"}`.

Link time is A's clock. B takes two samples (messages 1→2 and 3→4), keeps the one with the shorter round trip and assumes
A's stamp was taken at its midpoint; the error is at most half that round trip plus about 2 ms of rounding. A reads its
wall clock once (`ta`) and then counts on its monotonic clock, so a clock correction during the handshake changes nothing.
Handshake messages are at most about 6,000 bytes; an implementation may refuse longer ones (Python: over 16 KiB) without
parsing them. Either side gives up 30 s after its first message. Clocks need not be synchronised beforehand.
A single sample is not enough: message 1 may wait while the peer starts up. In message 3, `t2 = ta +` (time since message 2
arrived), which never runs ahead of A. A accepts `ta ≤ t2 ≤ ta + elapsed + 50 ms`; B accepts
`T2.t1 ≤ t2' ≤ link time + RTT + 50 ms`. An optional round-trip limit is checked against the shorter of each side's two samples.

### Frames

    head  = 0x01 ‖ type(1) ‖ u64be(seq) ‖ u64be(t)                        (18 bytes)
    fk    = MAC(kDir, head ‖ lon(t) ‖ lat(t) ‖ az)      state of the sender's token, big-endian u64 each
    frame = head ‖ AES-256-GCM(fk, iv = u96(seq), plaintext, aad = head)

Receiver order: length/version → token active time → freshness |now - t| ≤ Δ → replay window (1024) → AEAD →
commit seq. Lost frames never block later ones. A sender stops after 2^32 frames.

Device ids are 1 to 128 characters without `|` or line breaks.

## 10. Meeting — two planets for one act

The registered key is permanent; the planets that do the work are not. For every act (a login, a transfer, opening a door, a
conversation) each side makes one planet token. The two meet, the act is carried out, and both are forgotten.

    messages 1-6   the link handshake of section 9
    message 7      B → A   frame type 1:  u8(length of act) ‖ act (UTF-8, 1 to 64 bytes) ‖ data

A holds a list of acts it allows. If message 7 has another type, is malformed or names an act that is not allowed, A ends the
meeting. B is ready when it has sent message 7, A when it has accepted it; a refusal is not reported to B, which learns from the first frame of A
that the act was accepted. Both sides use these frames in either direction:

| type | meaning |
|---|---|
| 0 | data |
| 2 | final: data; the sender ends the meeting after sealing it, the receiver after opening it |

Messages 1-7 must arrive in order; a transport that loses or reorders messages needs its own repetition for them. The frames
after them may be lost or reordered. A frame of another type is refused. **Ending** means forgetting the channel keys and both planet tokens. A meeting ends with a
final frame, on request of the local program, when the active time of section 9 has passed, or when no authentic frame (of any
type) has arrived from the peer for the idle limit (default 60 s, may be switched off), counted from message 6. An
implementation may check both limits when it is next used; until then the forgotten values can still be in memory, but nothing
is sealed or opened with them. A handshake that fails ends the meeting at once, so one forged message can stop messages 1-6 and
the act has to be started again. After the handshake, frames that are forged, damaged, replayed or stale are refused and do
**not** end the meeting.

The act may take one message or 30 minutes; the planets stay the same for as long as it lasts, while the state that keys each
frame changes with time. If the final frame is lost, one side does not learn the result. An act that must not be carried out
twice therefore needs an identifier in its data, so that a second meeting can ask for the result of the first.

The registered key remains on both devices. Whoever steals it can start new meetings under that identity. Recorded earlier
meetings stay closed (section 9).

## 11. Storage planet

A planet with a size and a life that carries data. The owner keeps the planet; the encrypted data may be copied anywhere.

    id: 16 random bytes,  seed: 32 random bytes,  size: capacity in bytes,  life: milliseconds from creation
    radius = (3·size / 4π)^(1/3)                                    one unit of volume per byte; for display
    pk_i   = MAC(seed, "OSF|storage|" ‖ id ‖ u64be(i))
    file   = "OSFSTOR\n" ‖ id ‖ c_0 ‖ c_1 ‖ ...
    c_i    = AES-256-GCM(pk_i, iv = 0^96, piece i, aad = id ‖ u64be(i) ‖ last)
    saved  = encrypt(key, JSON [size, life, recipient, creation time in ms, hex(id), hex(seed), true], aad = "storage-planet")

`saved` (section 6) lets the owner store the planet between two runs of a program. Every copy has to be deleted to end the planet early.
It is refused when its life is over. The life is checked by the wall clock and, while the planet is in memory, also by the monotonic
clock, so that setting the clock back does not add to it. For a saved planet the owner's wall clock has to be right. A wall
clock that shows a time more than 1 s before the creation ends the planet for good.

Pieces are 1 MiB of plaintext; the last one is shorter or full, and empty data has one empty piece. `last` is one byte, 1 for the
last piece. A planet is loaded once, so every `pk_i` encrypts one plaintext. An implementation that can store a planet must
not store one that has not been loaded: two copies could then be loaded with different data under the same keys.

To read, the recipient opens a meeting with the owner for the act `osf.storage` with the 16-byte id as data. It asks for a piece
with a data frame `u64be(i)` and receives a data frame `pk_i`. Before it answers, the owner checks that the meeting was held with
the recipient this planet was made for: the id is in the file and may be public. When the life has ended the owner forgets the seed and answers with
an empty final frame. From then on no copy of the file can be decrypted, except pieces whose keys were handed out before.

The end is enforced by the owner's device and clock, not by the recipient's: the owner must be reachable while the data is read.
A recipient who has received a key can keep it, and can keep what it has read.

## 12. Pairing — a first key between two devices

A starts, B answers. Two people compare six digits. JSON arrays and objects are written without a fixed form; both sides hash the received
bytes. `pkA` is the X25519 public key, with `X25519MLKEM768` followed by the ML-KEM-768 encapsulation key.

    ra = JSON [suite, tA in ms, hex(32 random bytes), hex(pkA)]
    m1 = {"commit": hex(SHA-256("osf pair commit" ‖ ra))}
    m2 = rb = JSON [hex(32 random bytes), hex(pkB)]
    m3 = ra                                                          B checks the commitment, the suite and the form
    ss = X25519 [‖ ML-KEM shared secret],  ct = the ML-KEM ciphertext, empty with X25519
    prk = HMAC(SHA-256("osf pair|" ‖ ra ‖ "|" ‖ rb ‖ "|" ‖ hex(ct)), ss)
    m4 = hex(ct) ‖ "." ‖ hex(HMAC(prk, "osf pair check" ‖ 0x01))     A checks it
    code = first 8 bytes of SHA-256("osf pair code|" ‖ ra ‖ "|" ‖ rb) mod 1,000,000, six digits
    key = (t0 = tA, seed = HMAC(prk, "osf pair key" ‖ 0x01))         used only after both people have found the codes equal

A is bound to `ra` before it sees `rb`, and B has sent `rb` before it sees `ra`, so an attacker in the middle has one chance in a million per
attempt. The attacker can compute the code before it is shown and give up the attempt. Therefore a person must start every attempt, only one
may be open, and unfinished attempts must be shown. The reference implementation ends an attempt after 120 s.

## 13. What OSF does and does not protect

Protects (given a secret seed): forgery, modification, replay, reflection, cross-protocol reuse, key-exchange
substitution, and — for links — later decryption after the seed leaks (ephemeral keys erased).
**Does not protect** against: a flood of recorded first link messages, each of which costs the accepting device one key
exchange (the handshake never completes; limit the rate);  theft of the seed or a compromised endpoint; a real-time relay inside Δ; radio jamming
or traffic blocking (it is *detected*, not prevented); non-repudiation disputes between key holders.
With `X25519` only, recorded traffic is not safe from a future quantum computer; use `X25519MLKEM768`.
