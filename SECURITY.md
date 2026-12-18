# Security Policy

## Reporting a vulnerability

Email **official@winnerbrothers.org** (or jason@winnerbrothers.org) with details
and a proof of concept. We aim to acknowledge within 5 business days and
coordinate a fix + disclosure timeline. Please do not open a public issue for an
unpatched vulnerability.

For the **specific claim** that observed OSF tags do not let an attacker forge
the next one, there is a public,
self-verifying challenge — see [`challenge/`](./challenge/) and
<https://winnerbrothers.github.io/osf/>.

## Honest security model — read this before deploying

OSF's security rests on the **secret key `K`** staying secret. The algorithm is
fully open by design (Kerckhoffs's principle). Two things you must understand:

### 1. Key storage — default is plaintext process memory (NOT an HSM)

- `osf.keygen()` produces `K` with a CSPRNG (`os.urandom`) and holds it in
  **ordinary process memory**. It is **not** in an HSM, TPM, or secure enclave.
- The `hsm_attested` field on a defense `Device` is a **metadata flag** (a claim
  you record); it does **not** move the key into hardware or enforce anything.
- Python cannot reliably wipe secrets from memory (immutable `bytes`/`str` are
  copied; the GC relocates them), so `K` can linger. Plaintext-memory keys are
  exposed to memory dumps, swap/hibernation files, core dumps, a debugger/root,
  cold-boot attacks, and memory-scraping malware.
- **Important:** the formal OSF theorems assume `K` is **never exposed to the
  adversary**; isolation (HSM / enclave) is how deployments meet that
  assumption. Plaintext memory does **not** meet it reliably, so real-world
  security is weaker than the analytic bounds until you isolate the key.
- `K` is a **long-term shared secret**, exchanged once at setup (symmetric, like
  a TOTP seed). The verifier's registration record *is* `K`, so whoever obtains
  the record store can impersonate the user.

**Mitigations today:** never log `K`; disable core dumps; encrypt swap; use
short-lived keys; run inside a hardened enclave where possible.

**Roadmap (priority):** a pluggable key backend — software (default) →
PKCS#11 / cloud KMS / TPM / Secure Enclave — so production and defense
deployments keep `K` in hardware. Until shipped, treat key isolation as
**bring-your-own**.

### 2. Post-quantum scope

The authentication core reduces to SHA-256 / HMAC-SHA-256 (hash-based; Shor does
not apply; under Grover ≈79 bits, which is **below NIST post-quantum Category 1**).
The **forward-secrecy** layer uses ECDH P-256 — **classical DDH, not
post-quantum** (breakable by Shor). For post-quantum forward secrecy, pair with
ML-KEM. Do not represent the ECDH layer as quantum-safe.

### 3. Relay and scope of the bounds

- **Δ is a freshness window, not a distance bound.** A real-time relay that
  forwards messages within Δ is **not** prevented by OSF alone. Relay defence
  needs round-trip-time distance bounding (roadmap).
- Forgery resistance is ≈ `min(λ, w)` with λ ≈ 159 bits — a **conditional**
  bound on the state's min-entropy, not an unconditional guarantee.

### 4. Certification

HMAC-SHA-256 is an approved algorithm under FIPS 140-3 and on the KCMVP list;
**this library is not a validated module.**

## Scope

This policy covers the `planet-osf` package and the `osf-core` crate in this
repository. It does not authorize testing against any live third-party system.

---

Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook,
NOH Taegyeong · PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
