# Changelog

## 0.3.1

New tag and data format in all languages. It does not accept data of older versions. The tag of 0.1.0 stays in `osf.legacy`
(Python) so that the public challenge can still be checked.

Security fixes — **anyone using 0.1.0 to 0.3.0 should stop**:

- `osf.messaging` (0.1.0–0.3.0): the exchanged public keys were not authenticated, so an attacker in the middle could read
  the channel. Replaced by `osf.Link`.
- `osf.defense.derive_session_key` (0.1.0–0.3.0): computed from transmitted values only, so an observer could derive the
  key and forge commands. Replaced by `Link` and `CommandLink`.
- Login proved only the client to the server. Now the server proves itself first, and both proofs contain the address of the
  site, so that a phishing site cannot relay a login to the real server.
- The attack harness reported some attacks as failed without running them. Rewritten; every attack is executed.
- Tags used floating-point mathematics: 3 of 20,000 differed between Windows and Linux. Now integers only.

Added: Java, .NET and Go versions; encryption of text and files, password-wrapped keys, device links with forward secrecy and optional ML-KEM-768,
link monitoring, pairing, PKCS#11 keys, replay-safe transactions, database stores, JavaScript library, C link API,
command line, cross-language and fuzz tests.

Removed: the PyO3 and ext-php-rs extensions, which offered the 0.1.0 tag only. The plain Python and PHP versions do everything.
