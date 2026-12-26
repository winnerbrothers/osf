# OSF for .NET

Encryption, signed data, passwordless login and device links with one shared key, for .NET 8 and later. The data format is
the same as in the Python, PHP, JavaScript, Rust and C versions.

## Install

The packages are not on nuget.org yet. Get the source and refer to the projects you need:

```bash
git clone https://github.com/winnerbrothers/osf
dotnet add reference osf/dotnet/PlanetOsf/PlanetOsf.csproj
dotnet add reference osf/dotnet/PlanetOsf.Link/PlanetOsf.Link.csproj    # only for device links and meetings
```

`PlanetOsf` has no dependencies. `PlanetOsf.Link` needs X25519, which .NET 8 does not have, and takes it from
[BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography).

Every file that uses the library starts with:

```csharp
using PlanetOsf;
```

## Encrypt

```csharp
string key = Osf.NewKey();                                  // secret: keep it like a password
string box = Osf.Encrypt(key, "hello");                     // text or byte[]
Console.WriteLine(Osf.DecryptText(key, box));               // hello
string backup = Osf.LockKey(key, "a long passphrase");      // for backups
Console.WriteLine(Osf.UnlockKey(backup, "a long passphrase") == key);
```

A wrong key or altered data throws `Rejected`; its `Reason` says why.
`Osf.EncryptFile(key, source, target)` and `Osf.DecryptFile` handle files of any size with constant memory.

## Sign

```csharp
string token = Osf.Sign(key, "pay 100");
Console.WriteLine(Osf.Verify(key, "pay 100", token));       // True
Console.WriteLine(Osf.Verify(key, "pay 900", token));       // False
Console.WriteLine(Osf.Verify(key, "pay 100", token, maxAgeMs: 60_000));   // True for one minute
```

Whoever can verify can also sign, so this proves nothing to third parties. `Verify` accepts the same token again;
`Osf.SignTx` with `TxVerifier` accepts it once.

## Login

```csharp
var server = new LoginServer(Osf.NewKey(), site: "https://example.com");   // this key encrypts the stored user keys
string userKey = await server.EnrollAsync("이순신");         // give it to the user once, over https
var client = new LoginClient("이순신", userKey, "https://example.com");      // on the user's device
LoginChallenge challenge = await server.ChallengeAsync(client.Start());
string? session = await server.LoginAsync(client.Answer(challenge));      // null if refused
Console.WriteLine(await server.WhoamiAsync(session));       // 이순신
```

The three messages turn into the same JSON as in the other languages, so `js/osf.js` can log in from a browser:

```cs
app.MapPost("/challenge", (LoginHello m) => server.ChallengeAsync(m));
app.MapPost("/login", async (LoginAnswer a) =>
    await server.LoginAsync(a) is { } session ? Results.Ok(new { session }) : Results.Unauthorized());
```

Users are kept in memory by default. To keep them in a database, implement `IStore` and pass it to `LoginServer`.

### Two new planets for every login

With `PlanetOsf.Link`, `MeetAsync` gives the server's side of a [meeting](#meeting): both sides make a planet for this one login
and forget it afterwards. The login above needs two round trips less and uses the registered planet.

```csharp
var ask = Meeting.Request(userKey, me: "이순신", peer: "https://example.com", act: "login");   // on the user's device
var answer = await server.MeetAsync("이순신");              // on the server
byte[]? step = ask.Start();                                 // each message is one HTTP request or answer
for (var turn = answer; step != null; turn = turn == answer ? ask : answer) step = turn.Step(step);
string? ticket = await server.SessionAsync(answer);         // null if refused
ask.Hear(answer.Finish());                                  // both planets are gone
Console.WriteLine(await server.WhoamiAsync(ticket));        // 이순신
```

For another act, for example a payment, use `server.MeetAsync(user, ["transfer"])` and **check `server.HoldsAsync(meeting)` in the
same transaction that carries the act out.** It is false when the user's key was replaced or the user removed in the meantime.

## Link two devices

```csharp
var drone = Link.Connect(key, me: "drone-1", peer: "base");
var ground = Link.Accept(key, me: "base", peer: "drone-1");
byte[]? message = drone.Hello();
for (var turn = ground; message != null; turn = turn == ground ? drone : ground) message = turn.Step(message);
byte[] frame = drone.Channel!.Seal("battery 80%");
Console.WriteLine(ground.Channel!.OpenText(frame));         // battery 80%
```

On real devices, send each message over your network and give what arrives to `Step`, until `Channel` is set. If `Step`
throws, start again with a new `Link`. Lost or reordered frames do no harm; a repeated frame throws `Rejected`.
A Python peer must choose `suite="X25519"`,
a Go peer `Suite = osf.SuiteX25519`.

## Meeting

One key can serve for many acts: opening a door, a transfer, a conversation. For every act each side makes a planet of its own,
and both planets are forgotten when the act ends.

```csharp
var phone = Meeting.Request(key, me: "phone", peer: "door", act: "open", data: "room 3");
var door = Meeting.Accept(key, me: "door", peer: "phone", allowedActs: ["open"]);
byte[]? next = phone.Start();
for (var turn = door; next != null; turn = turn == door ? phone : door) next = turn.Step(next);
Console.WriteLine(door.Act);                                // open
Console.WriteLine(door.HearText(phone.Say("two people")));  // two people
Console.WriteLine(phone.HearText(door.Finish("opened")));   // opened
Console.WriteLine(phone.Alive || door.Alive);               // False
```

Between `Ready` and the end, both sides can use `Say` and `Hear` as often as they like. `Finish` sends the last message; `End`
stops without telling the peer. A meeting also ends after `idleMs` without a valid message from the peer (60 seconds;
`null` for no limit) and after `activeMs` (one hour); both are checked at the next call. A failed handshake or an act that is not
allowed ends it at once. After the handshake, a forged, repeated or late message throws `Rejected` and does not end it. Once a
meeting has ended, `Say`, `Hear` and `Finish` throw `Rejected` with the reason `the planets are gone`.

If the last message is lost, one side does not learn the result. Put an identifier in the data of an act that must not be carried
out twice. A Python peer must choose `suite="X25519"`,
a Go peer `Suite = osf.SuiteX25519`.

## Storage planet

Data with a limited life. The size of the planet is its capacity. The packed file may be copied anywhere; its keys come only from
the planet, which stays with the owner.

```csharp
byte[] film = new byte[3_000_000];
var planet = new StoragePlanet(film.Length, lifeMs: 8 * 3600_000, recipient: "ET");   // capacity, life, recipient
using var packed = new MemoryStream();                      // or File.Create("film.osf")
planet.Pack(new MemoryStream(film), packed);

var visitor = new Visitor(packed);                          // on ET's device
Meeting et = visitor.Meeting(key, me: "ET", owner: "이순신"), owner = planet.Meeting(key, me: "이순신");
byte[]? go = et.Start();
for (var turn = owner; go != null; turn = turn == owner ? et : owner) go = turn.Step(go);
for (var i = 0; i < visitor.Pieces; i++)
{
    var reply = planet.Answer(owner, visitor.Ask(et, i));   // one message each way for every MiB
    byte[] data = visitor.Read(et, i, reply);
}
planet.End();                                               // or 8 hours later: no more keys are given out
Console.WriteLine(planet.Alive);                            // False
```

The owner must be reachable while the data is read. What the recipient has read before the end stays with the recipient.
`planet.Save(key)` and `StoragePlanet.Load(key, text)` keep a planet between two runs of a program.

## Run the tests

You need the .NET 8 SDK; `python3` with `cryptography`, and `node`, for the tests against the other languages; `php` is optional.

```bash
bash dotnet/tests/run.sh
```

Build output goes to `~/osfdotnet`, or to `$OSF_DOTNET_OUT`.

## Limits

Not included: the ML-KEM-768 link suite, pairing and HSM keys (use the Python version). This is not a
validated cryptographic module and has had no independent security audit. See [SECURITY.md](../SECURITY.md) and the
[specification](../spec/OSF.md).

Free for noncommercial use under PolyForm Noncommercial 1.0.0 ([LICENSE](../LICENSE)). Commercial or production use needs a
separate licence ([LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md)).
