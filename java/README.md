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
  <version>0.3.3</version>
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

### Two new planets for every login

`meet` gives the server's side of a [meeting](#meeting): both sides make a planet for this one login and forget it afterwards. The
login above needs two round trips less and uses the registered planet.

```java
Meeting ask = Meeting.request(userKey, "이순신", "https://example.com", "login");   // on the user's device
Meeting answer = server.meet("이순신");                      // on the server
byte[] step = ask.start();                                  // each message is one HTTP request or answer
for (Meeting to = answer; step != null; to = to == answer ? ask : answer) step = to.step(step);
String session2 = server.session(answer);                   // null if refused
ask.hear(answer.finish());                                  // both planets are gone
```

For another act, for example a payment, use `server.meet(user, Set.of("transfer"))` and **check `server.holds(meeting)` in the same
transaction that carries the act out.** It is false when the user's key was replaced or the user removed in the meantime.

## Device link

```java
Link drone = Link.connect(key, "drone-7", "ground");        // the two devices hold the same key
Link ground = Link.accept(key, "ground", "drone-7");
byte[] m = drone.hello();                                   // six messages; send them over any network
for (Link to = ground; m != null; to = to == ground ? drone : ground) m = to.step(m);

byte[] frame = ground.channel().seal("turn left");          // lost or reordered frames do no harm
byte[] order = drone.channel().open(frame);
```

If a handshake message is lost, start again with a new `Link`. A peer in Python must use
`suite="X25519"`, one in Go `Suite = osf.SuiteX25519`.

## Meeting

A meeting is made for one act: a payment, opening a door, a conversation. Each side makes a planet for it, and both forget the
planets and the keys made for the meeting when the act is done.

```java
import java.util.Set;

Meeting phone = Meeting.request(key, "이순신", "정문", "열기");      // who asks, whom, and for what
Meeting door = Meeting.accept(key, "정문", "이순신", Set.of("열기"));  // the acts this side allows
byte[] n = phone.start();                                   // seven messages; send them over any network
for (Meeting to = door; n != null; to = to == door ? phone : door) n = to.step(n);

byte[] question = phone.say("which door?");                 // as many messages as you need, both ways
String heard = new String(door.hear(question), "UTF-8");
byte[] last = door.finish("opened");                        // the last message; the door's planets are gone
String result = new String(phone.hear(last), "UTF-8");      // "opened"; now the phone's are gone too
boolean over = !phone.alive() && !door.alive();             // true
```

`request` also takes data for the act; the other side reads `act()` and `data()` once `ready()` is true. A meeting also ends
with `end()`, when the handshake fails or the act is not allowed, after 60 seconds without a valid message from the peer, and
after one hour. To change the limits pass `new Meeting.Options().idleMs(...).activeMs(...)`; `Double.POSITIVE_INFINITY` switches the
idle limit off. Once the planets have met, a forged, repeated or old message is refused and does not end the meeting. After
the end every call that needs the planets throws `Rejected` with the reason "the planets are gone". A peer in Python must use
`suite="X25519"`, one in Go `Suite = osf.SuiteX25519`.

If the last message is lost, one side does not learn the result. Put an identifier in the data of an act that must not be
carried out twice.

## Storage planet

Data with a limited life. The size of the planet is its capacity. The packed file may be copied anywhere; its keys come only from the
planet, which stays with the owner.

```java
Path film = Files.write(Path.of("film.mp4"), new byte[3_000_000]), packed = Path.of("film.osf");
StoragePlanet planet = new StoragePlanet(Files.size(film), 8 * 3600_000L, "ET");   // capacity, 8 hours, recipient
try (InputStream in = Files.newInputStream(film); OutputStream out = Files.newOutputStream(packed)) { planet.pack(in, out); }

try (Visitor visitor = Visitor.open(packed)) {                // on ET's device
    Meeting et = visitor.meeting(key, "ET", "이순신"), owner = planet.meeting(key, "이순신");
    byte[] s = et.start();
    for (Meeting to = owner; s != null; to = to == owner ? et : owner) s = to.step(s);
    for (long i = 0; i < visitor.pieces(); i++) {
        byte[] reply = planet.answer(owner, visitor.ask(et, i));  // one message each way for every MiB
        byte[] data = visitor.read(et, i, reply);
    }
}
planet.end();                                                 // or 8 hours later: no more keys are given out
```

The owner must be reachable while the data is read. What the recipient has read before the end stays with the recipient.
`planet.save(key)` and `StoragePlanet.load(key, text)` keep a planet between two runs of a program.

## Errors

Whatever is refused throws an `OsfException`, usually `OsfException.Rejected` with a `reason()`. `verify`, `login` and `whoami`
return false or null instead.

## Tests

    bash test.sh        # plain javac; also tests against Python, and JavaScript and PHP if installed
    mvn test            # Java only

More: [API](../docs/API.md), [specification](../spec/OSF.md), [licence](../LICENSE), [security](../SECURITY.md).
This library is not a validated cryptographic module.
