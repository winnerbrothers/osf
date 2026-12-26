package osf_test

import (
	"fmt"
	"log"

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
