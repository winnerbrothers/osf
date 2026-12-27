# Changelog

## main, not yet in a package

Formats are unchanged. Two checks are stricter: the names that `enroll` accepts, and upper-case hexadecimal digits.

- `Meeting` (Python, PHP, JavaScript, Java, .NET, Go, Rust, C): two planets made for one act and destroyed when it is done. Specification,
  section 10.
- `StoragePlanet`, `Visitor` (all eight languages) and `Space` (all but Rust and C): data with a limited life and a set capacity. A
  planet saved in one language can be loaded in another. Section 11.
- File encryption writes the target to the disk before it returns (Python, PHP, Java). `osf_encrypt_file` and `osf_decrypt_file` in PHP ended
  without an error when the target could not be replaced (also in 0.3.2).
- File encryption in JavaScript, .NET, Go, Rust and C, in the format that Python, PHP and Java already had.
- `LoginServer.meet`, `holds`, `session` (Python, PHP, JavaScript, Java, .NET, Go): login and other acts of a user as meetings. The example sites use
  them.
- A storage planet in memory also counts its life on the monotonic clock, refuses fractions and names that a meeting cannot use, and cannot
  be copied (Python, PHP). `php/osf.php`: a `Channel` cannot be cloned.
- Example login sites for Node.js, Java, Go and C#, next to those for Python and PHP. `tools/test_sites.py` runs and attacks all six.
- The example sites end the old session on a new login, set `Secure` from the configured address, close slow connections and limit open meetings.
  The PHP example no longer takes a directory in `/tmp` that belongs to somebody else; the Python example refused no negative length (both also
  in 0.3.2). `FileStore` (PHP) refuses a directory that everybody can write to.
- Found by an independent review of the parts that exist only in Python (all also in 0.3.2): `Pairing.finish` raised `KeyError` for a hostile
  message; a pairing has a time limit now, and the documentation says why it must be started by a person; `HsmKey.create` refuses a label
  that exists, and a PIN is checked although the session is open; `osf encrypt` refuses to replace the key file; `ClockGuard` keeps reporting
  a clock that stays wrong. The specification describes pairing (section 12).
- Found by independent reviews of the core in all languages (the first six also in 0.3.2):
  - `PdoStore.put` (PHP) replaced an entry in two statements on MySQL and PostgreSQL. In the moment between them, during `replaceKey`,
    somebody else could register the name of that user. It is one statement now. **Anyone who uses `replaceKey` with `PdoStore` should update.**
  - `PdoStore` in a table that is not UTF-8: sessions of users with Korean names could not be stored. Sessions are stored in another form now:
    **users of a PHP site log in once more after the update.** `FileStore` leaves files of other programs in its directory alone. `FileStore` in a directory whose name contains `[`
    or `*` did not find its files, and a failed write ended without an error.
  - `TxVerifier` (all six languages that have it) never removed old transactions from its store. It does so once a minute now, in PHP at every
    call (`FileStore`: at one of 50).
  - A limit of NaN for the round trip switched the check off in Python, PHP, JavaScript, Java and .NET, and
    so did -1 in C. Such limits are refused.
  - `TxVerifier.accept` raised an error for data that cannot be a transaction. It answers false. Times that overflow are refused.
  - `canonical_tx`: .NET signed a tuple as `{}` and could sign an object without its private parts; JavaScript did the same with `Date` and `Map`.
    Such values are refused, as are collections that hold more than their elements, such as
    `JObject`, `NameValueCollection` and XML nodes, which .NET signed without a part of their contents. Python signed only a part of a `SimpleCookie`
    or of a form with two values for one name, Java left out the defaults of `Properties`, Go rounded a `json.Number`. PHP takes `stdClass`, which keeps `{}` and `[]` apart.
  - PHP: `print_r`, `var_dump` and `serialize` of a `Meeting`, `Link`, `Channel` or `PlanetToken` no longer show secrets. Rust: the same for `Debug`.
  - Rust: keys are wiped where they were; moving them left copies in memory. The AES key schedule is wiped as well.
  - Rust: `osf-core` as a dependency of a program without the standard library did not build. The crate type is `rlib` now; the C library
    is built with `cargo rustc --lib --release --crate-type staticlib,cdylib`. CI builds such a program.
  - .NET and Java: `DecryptText` refuses bytes that are not text instead of replacing them. Go: `Remove` and `ReplaceKey` at the same moment.
  - Python: a `Channel` can be used from several threads.
- `formal/`: machine-checked models of the meeting and the login for ProVerif. `tools/compare.py`: one act by OSF, TLS 1.3 and Noise.
- `Channel.close` now also forgets both planets, and a `Link` does not keep them after the handshake.
- `enroll` (all six languages) refuses names that a login by meeting cannot use: `|`, line breaks, more than 128 characters.
  Users who already have such a name can still log in with `challenge` and `login`.
- Handshake and pairing messages with deeply nested JSON raised `RecursionError` instead of `Rejected` (Python, also in 0.3.2). A
  server loop that handles only errors of this library would have stopped.
- `LoginServer.login` raised `UnicodeEncodeError` for an answer whose `id` contained a lone surrogate (Python, also in 0.3.2). It
  returns `None` now.
- `osf sign`, `encrypt` and the other commands ended with a traceback when the key file was not a text file (also in 0.3.2). They print an
  error now. The command line and every function of the C API have tests; the C tests run with the address sanitizer.
- Handshake messages with upper-case hexadecimal digits are refused (Python, PHP), as the specification always said and the other
  languages already did.

## 0.3.2

Tags and data formats are those of 0.3.1.

- Login (all six languages): a login with the old key that was under way while the user was removed could store its session
  after the old sessions had been ended. The server now checks the enrolment again after storing the session.
- New `replace_key` / `replaceKey` / `ReplaceKeyAsync` / `ReplaceKey`: gives a user a new key in one step. Calling `remove`
  and then `enroll` left a moment in which somebody else could take the name.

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
