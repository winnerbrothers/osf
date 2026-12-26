# OSF for Java

Encryption, signatures, login without passwords and device links. Java 17 or newer, no dependencies. Data made here can be
read by the Python, PHP, JavaScript, Rust and C versions and the other way round.

## Install

The package is not on Maven Central. Build it once from this directory:

    mvn install

and add it to your project:

```xml
<dependency>
  <groupId>org.winnerbrothers</groupId>
  <artifactId>planet-osf</artifactId>
  <version>0.3.1</version>
</dependency>
```

Without Maven, compile the files in `src/main/java` together with yours; there is nothing else to download.

    import org.winnerbrothers.osf.*;

## Encrypt

```java
String key = Osf.newKey();                                  // keep it secret: whoever has it can read everything
String box = Osf.encrypt(key, "hello");                     // text that fits in a database, JSON or a URL
String text = Osf.decryptText(key, box);                    // "hello"
Osf.encryptFile(key, Path.of("a.txt"), Path.of("a.osf"));   // and decryptFile
String backup = Osf.lockKey(key, "a long passphrase");      // and unlockKey
```

## Sign

```java
String token = Osf.sign(key, "pay 100");
boolean good = Osf.verify(key, "pay 100", token);           // true
boolean bad = Osf.verify(key, "pay 900", token);            // false
```

Both sides hold the same key, so a token proves nothing to a third party. To accept a payment only once, use `Osf.signTx`
and `TxVerifier`.

## Login

```java
LoginServer server = new LoginServer(Osf.newKey()).withSite("https://example.com");  // this master key protects the stored user keys
String userKey = server.enroll("이순신");                    // give it to the user once, over https

LoginClient client = new LoginClient("이순신", userKey).withSite("https://example.com");
String session = server.login(client.answer(server.challenge(client.start())));   // null if refused
String user = server.whoami(session);                       // "이순신"
```

Between two machines send `toJson()` of each message and read it with `fromJson()`, or call
`client.login(challengeUrl, loginUrl)`. Users are kept in memory; to keep them in a database implement `Store` and pass it
to `LoginServer`.

## Device link

```java
Link drone = Link.connect(key, "drone-7", "ground");        // the two devices hold the same key
Link ground = Link.accept(key, "ground", "drone-7");
byte[] m = drone.hello();                                   // six messages; send them over any network
for (Link to = ground; m != null; to = to == ground ? drone : ground) m = to.step(m);

byte[] frame = ground.channel().seal("turn left");          // lost or reordered frames do no harm
byte[] order = drone.channel().open(frame);
```

If a handshake message is lost, start again with a new `Link`. A peer in Python must use `suite="X25519"`.

## Errors

Whatever is refused throws an `OsfException`, usually `OsfException.Rejected` with a `reason()`. `verify`, `login` and `whoami`
return false or null instead.

## Tests

    bash test.sh        # plain javac; also tests against Python, and JavaScript and PHP if installed
    mvn test            # Java only

More: [API](../docs/API.md), [specification](../spec/OSF.md), [licence](../LICENSE), [security](../SECURITY.md).
This library is not a validated cryptographic module.
