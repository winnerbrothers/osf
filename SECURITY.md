# Security

## Reporting a vulnerability

Email **official@winnerbrothers.org** with steps to reproduce. Please do not open a public issue for an unfixed problem.
We aim to answer within five working days. This policy does not authorise testing against live systems of others.

## Supported versions

| Version | |
|---|---|
| `main` | supported |
| 0.3.3 | supported |
| 0.3.2 | same formats; **update**. In PHP with `PdoStore` on MySQL or PostgreSQL somebody else could take the name of a user during `replaceKey`; for some data types a transaction was signed without a part of its contents; see [CHANGELOG.md](CHANGELOG.md) |
| 0.3.1 | same formats; update, see [CHANGELOG.md](CHANGELOG.md) |
| 0.1.0 – 0.3.0 | **do not use**, see [CHANGELOG.md](CHANGELOG.md) for the defects |

## What the security rests on

| Function | Assumption |
|---|---|
| `sign`, `verify`, login | HMAC-SHA-256 is a pseudorandom function; the 256-bit key is secret and random |
| `encrypt`, files, frames | the above, and AES-256-GCM is a secure authenticated cipher |
| `Link`, `Meeting`: authentication | the above |
| `Meeting`: other acts stay closed when the keys of one leak | the planets and the one-time keys of every act are independent random values, forgotten at its end |
| `StoragePlanet`: the file cannot be read after the end | the above, and that the owner's device forgets the seed and its clock is right |
| `Link`, `Meeting`: recorded traffic stays secret after the key leaks | X25519, or with `X25519MLKEM768` at least one of X25519 and ML-KEM-768 |
| `Pairing` | X25519 as above, SHA-256 is collision resistant, and two people compare the six digits of an attempt they started |
| `lock_key` | the strength of the password (PBKDF2-HMAC-SHA-256, 600,000 rounds) |

The planet rotation is an input to key derivation and adds no strength of its own. The argument is written out in the
accompanying paper (preprint, not peer reviewed). [`formal/`](formal/README.md) contains machine-checked models of the meeting and
of the login for ProVerif, with a list of what they do not cover.

## Out of scope: attacks that succeed

1. **A stolen registered key or a compromised device.** Both sides hold the same registered key. A thief can start new meetings
   under that name until the key is replaced.
2. **Relay inside the time window.** Genuine frames forwarded unchanged are accepted. `max_rtt_ms` narrows this.
3. **Jamming and traffic blocking.** Silence is noticed, not prevented. A single blocked command is noticed only if the program expects an answer to it.
4. **Traffic analysis.** Times, sizes and, in handshakes, device ids are visible.
5. **Disputes.** Either key holder could have produced a `sign` token.
6. **Request floods.** Limit rates in front of `LoginServer.challenge`, `LoginServer.meet`, `Meeting.accept` and `Link.accept`.
7. **A disturbed start.** One altered message among the first six ends a meeting; the act has to be started again.
8. **What a recipient has read.** The end of a storage planet does not remove copies made before.

## Keys in memory

Without an HSM, keys live in process memory. At the end of a meeting the library drops
the planets and the keys, but Python, PHP and JavaScript cannot guarantee that memory is wiped. Rust
and C wipe keys and planets when they are dropped; copies made while computing may remain. Browsers hold saved keys as non-extractable WebCrypto keys: page scripts can use them
but not read them, so a script injection can act as the user while the page is open.

## Status

- **Not a validated module.** HMAC-SHA-256 and AES-256-GCM are FIPS-approved algorithms, but this library has not been
  validated under FIPS 140-3 or KCMVP.
- **No independent audit** has been done.
- HSM support was tested with the software emulator SoftHSM2 only.
- The `no_std` build is compiled in CI for Cortex-M4F and has not been run on a device.
- The public [challenge](https://winnerbrothers.github.io/osf/) covers the tag of package 0.1.0 only.
