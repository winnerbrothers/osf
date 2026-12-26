package osf_test

import (
	"bytes"
	"fmt"
	"log"
	"time"

	osf "github.com/winnerbrothers/osf/go"
)

func ExampleEncrypt() {
	key := osf.NewKey() // keep key.Text() secret, like a password
	box := osf.Encrypt(key, []byte("hello"))
	data, err := osf.Decrypt(key, box)
	if err != nil {
		log.Fatal(err) // wrong key, or the box was altered
	}
	fmt.Println(string(data))
	// Output: hello
}

func ExampleSign() {
	key := osf.NewKey()
	token := osf.Sign(key, []byte("pay 100"))
	fmt.Println(osf.Verify(key, []byte("pay 100"), token)) // true
	fmt.Println(osf.Verify(key, []byte("pay 900"), token)) // false
	// Output:
	// true
	// false
}

func ExampleLoginServer() {
	server := osf.NewLoginServer(osf.NewKey(), nil)
	server.Site = "https://example.com" // the address users type
	key, _ := server.Enroll("이순신")      // give key.Text() to the user once, over HTTPS
	client := osf.NewLoginClient("이순신", key)
	client.Site = "https://example.com" // the address this program is connected to

	challenge, _ := server.Challenge(client.Start()) // client -> server
	answer, err := client.Answer(challenge)          // server -> client; the server proves itself first
	if err != nil {
		log.Fatal(err)
	}
	session, err := server.Login(answer) // client -> server
	if err != nil {
		log.Fatal(err)
	}
	user, _ := server.WhoAmI(session)
	fmt.Println(user)
	// Output: 이순신
}

func ExampleLink() {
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
	fmt.Println(string(data), err)
	// Output: turn left <nil>
}

func ExampleMeeting() {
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
	fmt.Println(string(heard), string(answer), phone.Alive(), door.Alive())
	// Output:
	// open front
	// which floor? 2 false false
}

func ExampleLoginServer_Meet() {
	server := osf.NewLoginServer(osf.NewKey(), nil)
	server.Site = "https://example.com" // the address users type
	key, _ := server.Enroll("이순신")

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
	user, _ := server.WhoAmI(session)
	fmt.Println(user, err, ask.Alive(), answer.Alive())
	// Output: 이순신 <nil> false false
}

func ExampleStoragePlanet() {
	key := osf.NewKey()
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
	planet.End() // or 8 hours later: no copy can be decrypted any more
	fmt.Println(bytes.Equal(seen, film), err, planet.Alive())
	// Output: true <nil> false
}

func ExampleTxVerifier() {
	key := osf.NewKey()
	tx := map[string]any{"to": "김좌진", "amount": 500} // whole numbers or text, no fractions
	signed, _ := osf.SignTx(key, tx)

	bank := osf.NewTxVerifier(nil)
	first, _ := bank.Accept(key, tx, signed)
	second, _ := bank.Accept(key, tx, signed)
	fmt.Println(first, second)
	// Output: true false
}
