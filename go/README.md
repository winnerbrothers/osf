# OSF for Go

Encryption, signed data, passwordless login, secure device links and meetings. Go 1.24 or newer, standard library only.
Produces and accepts the same data as OSF for Python, PHP, JavaScript, Rust and C.

## Install

```bash
go get github.com/winnerbrothers/osf/go@v0.3.2     # without Meeting
go get github.com/winnerbrothers/osf/go@main       # with Meeting
```

    import osf "github.com/winnerbrothers/osf/go"

## Encrypt

```go
key := osf.NewKey() // keep key.Text() secret, like a password
box := osf.Encrypt(key, []byte("hello"))
data, err := osf.Decrypt(key, box)
if err != nil {
	log.Fatal(err) // wrong key, or the box was altered
}
```

Save the key with `key.Text()` and read it back with `osf.ParseKey(text)`. Printing a key shows only its fingerprint.
`osf.LockKey(key, password)` and `osf.UnlockKey` protect a backup with a password.
`osf.EncryptFile(key, source, target)` and `osf.DecryptFile` handle files of any size.

## Sign

```go
token := osf.Sign(key, []byte("pay 100"))
fmt.Println(osf.Verify(key, []byte("pay 100"), token)) // true
fmt.Println(osf.Verify(key, []byte("pay 900"), token)) // false
```

Both sides need the same key, so a token proves nothing to a third party. `SignFor` and `VerifyFor` add a purpose and a
maximum age.

## Login without a password

```go
server := osf.NewLoginServer(osf.NewKey(), nil)
server.Site = "https://example.com" // the address users type
key, _ := server.Enroll("이순신") // give key.Text() to the user once, over HTTPS
client := osf.NewLoginClient("이순신", key)
client.Site = "https://example.com" // the address this program is connected to

challenge, _ := server.Challenge(client.Start()) // client -> server
answer, err := client.Answer(challenge)          // server -> client; the server proves itself first
if err != nil {
	log.Fatal(err)
}
session, err := server.Login(answer) // client -> server
```

`server.WhoAmI(session)` returns the user. The messages are JSON structs; `client.Login` sends them over HTTP for you.
`nil` keeps users in memory: a real server needs a `Store` over its database (seven short methods) and a master key that is
saved outside that database.

### Two new planets for every login

`Meet` gives the server's side of a [meeting](#meeting): both sides make a planet for this one login and forget it afterwards.
The login above needs two round trips less and uses the registered planet.

```go
ask, _ := osf.RequestMeeting(key, "이순신", "https://example.com", "login", nil) // on the user's device
ask.Suite = osf.SuiteX25519
answer, _ := server.Meet("이순신", "login") // on the server, with the acts it allows

msg, err := ask.Start() // each message is one HTTP request or answer
for to, from := answer, ask; msg != nil && err == nil; to, from = from, to {
	msg, err = to.Step(msg)
}
if err != nil {
	log.Fatal(err)
}
session, err := server.Session(answer) // an error if refused
if err != nil {
	log.Fatal(err)
}
last, _ := answer.Finish(nil) // both planets are gone
_, err = ask.Hear(last)
```

For another act, for example a payment, name it in `Meet` and **check `server.Holds(meeting)` in the same transaction that carries the
act out.** It is false when the user's key was replaced or the user removed in the meantime.

## Link two devices

```go
key := osf.NewKey() // already present in both devices
drone, _ := osf.ConnectLink(key, "drone-7", "ground")
ground, _ := osf.AcceptLink(key, "ground", "drone-7")

m1, _ := drone.Hello() // six messages over UDP, TCP, serial, radio ...
m2, _ := ground.Step(m1)
m3, _ := drone.Step(m2)
m4, _ := ground.Step(m3)
m5, _ := drone.Step(m4)
m6, _ := ground.Step(m5)
if _, err := drone.Step(m6); err != nil {
	log.Fatal(err)
}

frame, _ := ground.Channel().Seal([]byte("turn left")) // lost or reordered frames do no harm
data, err := drone.Channel().Open(frame)
```

Check every error in a real program. The link uses X25519 with ML-KEM-768, like Python with a recent `cryptography`
package. For a device that runs PHP, JavaScript, Java, .NET, Rust or C, or Python without ML-KEM, set `link.Suite = osf.SuiteX25519` before the first message.

## Meeting

A meeting is a link for one act: a login, a transfer, opening a door, a conversation. Each side makes a planet token for it,
and both are forgotten when the act is done.

```go
key := osf.NewKey() // already present in both devices
phone, _ := osf.RequestMeeting(key, "phone", "door", "open", []byte("front"))
door, _ := osf.AcceptMeeting(key, "door", "phone", []string{"open"}) // the acts it allows

msg, err := phone.Start()
for to, from := door, phone; msg != nil && err == nil; to, from = from, to {
	msg, err = to.Step(msg) // seven messages over any transport
}
if err != nil {
	log.Fatal(err) // wrong key, name or act
}
fmt.Println(door.Act(), string(door.Data())) // open front

question, _ := door.Say([]byte("which floor?")) // any number of messages, both ways
heard, _ := phone.Hear(question)
last, _ := phone.Finish([]byte("2")) // the last one; the phone's side is over
answer, _ := door.Hear(last)         // and now the door's side
```

After the end `Alive()` is false and every message is refused with the reason `the planets are gone`. A meeting also ends:

- when the handshake fails or the act is not allowed;
- when `End()` is called, which does not tell the other side;
- after one minute without a valid message from the other side (`Idle`; 0 switches this off);
- one hour after the start (`Active`).

The two time limits are checked during calls, so a waiting program should call `Alive()` now and then. Set `Idle`, `Active`,
`Suite` and the other fields before the first message. Once the handshake is complete, a forged, damaged, repeated or old
message is refused and does not end the meeting.

If the last message is lost, one side does not learn the result. For an act that must not be done twice, put an identifier in
the data, so that a second meeting can ask what happened. The key stays on both devices: whoever steals it can start new
meetings.

## Storage planet

Data with a limited life. The size of the planet is its capacity. The packed file may be copied anywhere; its keys come only
from the planet, which stays with the owner.

```go
film := make([]byte, 3_000_000)
planet, _ := osf.NewStoragePlanet(int64(len(film)), 8*time.Hour, "ET") // capacity, life, recipient
var packed bytes.Buffer                                                // or a file
if _, err := planet.Pack(&packed, bytes.NewReader(film)); err != nil {
	log.Fatal(err)
}

visitor, _ := osf.OpenVisitor(bytes.NewReader(packed.Bytes()), int64(packed.Len())) // on ET's device
et, _ := visitor.Meeting(key, "ET", "이순신")
owner, _ := planet.Meeting(key, "이순신")
msg, err := et.Start()
for to, from := owner, et; msg != nil && err == nil; to, from = from, to {
	msg, err = to.Step(msg)
}
var seen []byte
for i := int64(0); i < visitor.Pieces() && err == nil; i++ {
	ask, _ := visitor.Ask(et, i) // one message each way for every MiB
	reply, _ := planet.Answer(owner, ask)
	var data []byte
	data, err = visitor.Read(et, i, reply)
	seen = append(seen, data...)
}
planet.End() // or 8 hours later: no more keys are given out
```

The owner must be reachable while the data is read. What the recipient has read before the end stays with the recipient.
`planet.Save(key)` and `osf.LoadStoragePlanet(key, text)` keep a planet between two runs of a program.

## Transactions that count once

```go
tx := map[string]any{"to": "김좌진", "amount": 500} // whole numbers or text, no fractions
signed, _ := osf.SignTx(key, tx)

bank := osf.NewTxVerifier(nil)
first, _ := bank.Accept(key, tx, signed)
second, _ := bank.Accept(key, tx, signed)
```

`first` is true, `second` is false.

## Errors

`osf.Reason(err)` gives the reason if data was refused, for example `malformed`, `forged`, `replay`, `stale` or `expired`.
`Decrypt`, `Verify`, login servers, channels and meetings can be used from many goroutines; a `Link` or `LoginClient` from one.

## Tests

From a checkout of the repository, in this directory:

```bash
go vet ./... && go test ./... && go test -race -short ./...
```

`-short` leaves out the password tests and the 4,000 damaged inputs, which are slow with `-race` and use no goroutines.

Tests with the other languages need `python3` with `cryptography`, `node` and `php`, and are skipped without them. Set
`OSF_REQUIRE_INTEROP=1` to make a missing one an error.

## Good to know

This is a protocol on standard algorithms, not a validated cryptographic module, and it has had no independent security
audit. What it does not protect against: [SECURITY.md](../SECURITY.md). Details: [specification](../spec/OSF.md).

Free for noncommercial use under [PolyForm Noncommercial 1.0.0](../LICENSE). Commercial or production use needs a
[separate licence](../LICENSE-COMMERCIAL.md).
