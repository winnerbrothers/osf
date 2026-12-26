package osf

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tests with the other languages of the repository. They need python3 with the `cryptography` package, node and php;
// what is missing is skipped, or fails if OSF_REQUIRE_INTEROP is set. OSF_C_PEER names a program built from interop/peer.c.
//
// The test program (go test -c -o osf-go) is also the Go side for the scripts in interop/:
//
//	osf-go connect|accept KEY ME PEER     like interop/peer.py
//	osf-go '["encrypt", KEY, "text"]'     like interop/call.py
//	osf-go cases.json                     like interop/fuzz.mjs
//	osf-go pack|own|visit KEY FILE        like interop/store.py
//	osf-go enc|dec KEY SOURCE TARGET      like interop/file.py

func TestMain(m *testing.M) {
	switch a := os.Args[1:]; {
	case len(a) == 4 && (a[0] == "connect" || a[0] == "accept"):
		in := bufio.NewReader(os.Stdin)
		session, err := peer(a[0], a[1], a[2], a[3], in, os.Stdout)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "ok", session)
	case len(a) == 4 && (a[0] == "enc" || a[0] == "dec"):
		k, do := must(ParseKey(a[1])), EncryptFile
		if a[0] == "dec" {
			do = DecryptFile
		}
		if err := do(k, a[2], a[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case len(a) == 3 && (a[0] == "pack" || a[0] == "own" || a[0] == "visit"):
		if err := store(a[0], a[1], a[2], bufio.NewReader(os.Stdin)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case len(a) == 1 && strings.HasPrefix(a[0], "["):
		json.NewEncoder(os.Stdout).Encode(call([]byte(a[0])))
	case len(a) == 1 && strings.HasSuffix(a[0], ".json"):
		fuzzCases(a[0])
	default:
		os.Exit(m.Run())
	}
}

func store(role, key, path string, in *bufio.Reader) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	k, h := must(ParseKey(key)), sha256.New()
	send := func(b []byte, err error) { fmt.Println(hex.EncodeToString(must(b, err))) }
	read := func() []byte { return must(hex.DecodeString(strings.TrimSpace(must(in.ReadString('\n'))))) }
	run := func(m *Meeting) {
		for !m.Ready() {
			if r := must(m.Step(read())); r != nil {
				send(r, nil)
			}
		}
	}
	switch role {
	case "pack":
		data := random(2_500_000)
		p, f := must(NewStoragePlanet(int64(len(data)), time.Minute, "ET")), must(os.Create(path))
		must(p.Pack(f, io.TeeReader(bytes.NewReader(data), h)))
		if err := errors.Join(f.Close(), os.WriteFile(path+".planet", []byte(must(p.Save(k))), 0o600)); err != nil {
			return err
		}
	case "own":
		p := must(LoadStoragePlanet(k, string(must(os.ReadFile(path+".planet")))))
		m := must(p.Meeting(k, "이순신"))
		m.Suite = SuiteX25519
		run(m)
		for range 3 {
			send(p.Answer(m, read()))
		}
		fmt.Fprintln(os.Stderr, "ok")
		return nil
	case "visit":
		f := must(os.Open(path))
		v := must(OpenVisitor(f, must(f.Stat()).Size()))
		m := must(v.Meeting(k, "ET", "이순신"))
		m.Suite = SuiteX25519
		send(m.Start())
		run(m)
		for i := range v.Pieces() {
			send(v.Ask(m, i))
			h.Write(must(v.Read(m, i, read())))
		}
	}
	fmt.Fprintf(os.Stderr, "ok %x\n", h.Sum(nil))
	return nil
}

func missing(t *testing.T, what string) {
	t.Helper()
	if os.Getenv("OSF_REQUIRE_INTEROP") != "" {
		t.Fatal("missing: " + what)
	}
	t.Skip("missing: " + what)
}

// peer runs one side of a link, one hex message per line, then 5 frames each way.
func peer(role, key, me, other string, in *bufio.Reader, out io.Writer) (string, error) {
	k, err := ParseKey(key)
	if err != nil {
		return "", err
	}
	read := func() []byte {
		s, _ := in.ReadString('\n')
		b, _ := hex.DecodeString(strings.TrimSpace(s))
		return b
	}
	write := func(b []byte) { fmt.Fprintf(out, "%x\n", b) }
	l, err := newLink(k, me, other, role == "connect")
	if err != nil {
		return "", err
	}
	l.Suite = SuiteX25519
	if role == "connect" {
		write(must(l.Hello()))
	}
	for l.Channel() == nil {
		m, err := l.Step(read())
		if err != nil {
			return "", err
		}
		if m != nil {
			write(m)
		}
	}
	c := l.Channel()
	for i := range 5 {
		write(must(c.Seal(fmt.Appendf(nil, "%s:%d", me, i))))
		if d, err := c.Open(read()); err != nil || string(d) != fmt.Sprintf("%s:%d", other, i) {
			return "", fmt.Errorf("frame %d: %q %v", i, d, err)
		}
	}
	return c.Session(), nil
}

func call(request []byte) any {
	var r []json.RawMessage
	must(0, json.Unmarshal(request, &r))
	s := make([]string, len(r)+2)
	for i, x := range r {
		json.Unmarshal(x, &s[i]) // the challenge of "answer" is not a string and is read below
	}
	if s[0] == "unlock" {
		return must(UnlockKey(s[1], s[2])).Text()
	}
	if s[0] == "answer" {
		c := NewLoginClient(s[1], must(ParseKey(s[2])))
		c.Site = "https://example.com"
		c.nonce = s[3] // fixed for the test
		var ch LoginChallenge
		must(0, json.Unmarshal(r[4], &ch))
		return must(c.Answer(ch))
	}
	k := must(ParseKey(s[1]))
	switch s[0] {
	case "encrypt":
		return EncryptAAD(k, []byte(s[2]), s[3])
	case "decrypt":
		return string(must(DecryptAAD(k, s[2], s[3])))
	case "sign":
		return Sign(k, []byte(s[2]))
	case "verify":
		return Verify(k, []byte(s[2]), s[3])
	case "lock":
		return must(LockKey(k, s[2]))
	}
	panic("unknown function")
}

func fuzzCases(path string) {
	var d struct {
		Key   string
		Cases [][2]string
	}
	must(0, json.Unmarshal(must(os.ReadFile(path)), &d))
	k := must(ParseKey(d.Key))
	for _, c := range d.Cases {
		var err error
		ok := true
		switch c[0] {
		case "decrypt":
			_, err = Decrypt(k, c[1])
		case "verify":
			ok = Verify(k, []byte("x"), c[1])
		case "key":
			_, err = ParseKey(c[1])
		case "token":
			_, err = parseToken(c[1])
		}
		if ok && err == nil {
			fmt.Print("1")
		} else {
			fmt.Print("0")
		}
	}
}

// ---------------------------------------------------------------------------

var languages = []string{"python", "js", "php", "c"}

// command prepares interop/<script> or testdata/<script> in another language.
func command(t *testing.T, lang, dir, script string, args ...string) *exec.Cmd {
	t.Helper()
	var c *exec.Cmd
	switch lang {
	case "python":
		c = exec.Command("python3", append([]string{"-B", script + ".py"}, args...)...)
		if c.Err == nil && exec.Command("python3", "-c", "import cryptography").Run() != nil {
			missing(t, "the Python package `cryptography`")
		}
	case "js":
		c = exec.Command("node", append([]string{script + ".mjs"}, args...)...)
	case "php":
		c = exec.Command("php", append([]string{script + ".php"}, args...)...)
	case "c":
		if os.Getenv("OSF_C_PEER") == "" {
			t.Skip("OSF_C_PEER is not set")
		}
		c = exec.Command(os.Getenv("OSF_C_PEER"), args...)
	}
	if c.Err != nil {
		missing(t, c.Err.Error())
	}
	if _, err := os.Stat("../interop"); err != nil {
		missing(t, "../interop (run the tests from a checkout of the repository)")
	}
	c.Dir = dir
	return c
}

func TestInteropLink(t *testing.T) {
	for _, lang := range languages {
		for _, role := range []string{"connect", "accept"} {
			t.Run("go "+role+"s "+lang, func(t *testing.T) {
				t.Parallel()
				k := NewKey().Text()
				theirs := map[string]string{"connect": "accept", "accept": "connect"}[role]
				c := command(t, lang, "../interop", "peer", theirs, k, "기지", "dev-1")
				var log bytes.Buffer
				c.Stderr = &log
				in, out := must(c.StdinPipe()), must(c.StdoutPipe())
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}
				defer time.AfterFunc(40*time.Second, func() { c.Process.Kill() }).Stop()
				session, err := peer(role, k, "dev-1", "기지", bufio.NewReader(out), in)
				in.Close()
				werr := c.Wait()
				check(t, err == nil && werr == nil && strings.HasPrefix(log.String(), "ok"), "%v, %v, %s", err, werr, &log)
				check(t, lang == "c" || strings.Contains(log.String(), session), "session %s, other side: %s", session, &log)
			})
		}
	}
}

func TestInteropData(t *testing.T) {
	for _, lang := range languages[:3] {
		t.Run(lang, func(t *testing.T) {
			t.Parallel()
			other := func(args ...any) (r any) {
				t.Helper()
				out, err := command(t, lang, "../interop", "call", string(must(json.Marshal(args)))).Output()
				if err != nil || json.Unmarshal(out, &r) != nil {
					t.Fatalf("%v: %s %v", args[0], out, err)
				}
				return r
			}
			key := NewKey()
			k := key.Text()
			check(t, other("decrypt", k, EncryptAAD(key, []byte("안녕 🌍"), "행 1"), "행 1") == "안녕 🌍", "encrypt in Go")
			check(t, string(must(DecryptAAD(key, other("encrypt", k, "안녕 🌍", "행 1").(string), "행 1"))) == "안녕 🌍", "decrypt in Go")
			check(t, other("verify", k, "x", Sign(key, []byte("x"))) == true, "sign in Go")
			check(t, other("verify", k, "y", Sign(key, []byte("x"))) == false, "sign in Go, other data")
			check(t, Verify(key, []byte("x"), other("sign", k, "x").(string)), "verify in Go")
			if !testing.Short() {
				check(t, other("unlock", must(LockKey(key, "비번")), "비번") == k, "lock in Go")
				check(t, must(UnlockKey(other("lock", k, "비번").(string), "비번")).Text() == k, "unlock in Go")
			}
			if lang != "python" { // Python is tested as a client in TestInteropLogin
				srv := NewLoginServer(NewKey(), nil)
				srv.Site = "https://example.com"
				must(0, srv.EnrollKey("이순신", key))
				n := strings.Repeat("ab", 32)
				var a LoginAnswer
				must(0, json.Unmarshal(must(json.Marshal(other("answer", "이순신", k, n, must(srv.Challenge(LoginHello{"이순신", n}))))), &a))
				_, err := srv.Login(a)
				check(t, err == nil, "login client in %s, server in Go: %v", lang, err)
			}
		})
	}
}

// remote is a running testdata/peer.*
type remote struct {
	t   *testing.T
	in  io.WriteCloser
	out *bufio.Reader
	log bytes.Buffer
}

func startRemote(t *testing.T, lang string) *remote {
	c := command(t, lang, "testdata", "peer")
	r := &remote{t: t, in: must(c.StdinPipe()), out: bufio.NewReader(must(c.StdoutPipe()))}
	c.Stderr = &r.log
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	kill := time.AfterFunc(40*time.Second, func() { c.Process.Kill() })
	t.Cleanup(func() { r.in.Close(); c.Wait(); kill.Stop() })
	return r
}

// try sends one operation, decodes the result into out and returns the other side's refusal, if any.
func (r *remote) try(out any, args ...any) string {
	r.t.Helper()
	r.in.Write(append(must(json.Marshal(args)), '\n'))
	line, err := r.out.ReadBytes('\n')
	var a struct {
		Ok    json.RawMessage
		Error string
	}
	if err != nil || json.Unmarshal(line, &a) != nil {
		r.t.Fatalf("%v: no answer: %v %s", args[0], err, &r.log)
	}
	if a.Error == "" && out != nil {
		if err := json.Unmarshal(a.Ok, out); err != nil {
			r.t.Fatal(err)
		}
	}
	return a.Error
}

func (r *remote) do(out any, args ...any) {
	r.t.Helper()
	if e := r.try(out, args...); e != "" {
		r.t.Fatalf("%v: %s", args[0], e)
	}
}

func TestInteropLogin(t *testing.T) {
	for _, lang := range languages[:2] {
		t.Run(lang, func(t *testing.T) {
			t.Parallel()
			r, key := startRemote(t, lang), NewKey()

			// client in Go, server in the other language
			var user, session string
			r.do(nil, "enroll", "이순신", key.Text())
			c := NewLoginClient("이순신", key)
			c.Site = "https://example.com"
			var ch LoginChallenge
			r.do(&ch, "challenge", c.Start())
			a := must(c.Answer(ch))
			r.do(&session, "login", a)
			r.do(&user, "whoami", session)
			check(t, len(session) == 64 && user == "이순신", "Go client: %q", user)
			session = ""
			r.do(&session, "login", a)
			check(t, session == "", "the same answer twice")

			// server in Go, client in the other language
			srv := NewLoginServer(NewKey(), nil)
			srv.Site = "https://example.com"
			must(0, srv.EnrollKey("이순신", key))
			var h LoginHello
			r.do(&h, "start", "이순신", key.Text())
			r.do(&a, "answer", must(srv.Challenge(h)))
			check(t, must(srv.WhoAmI(must(srv.Login(a)))) == "이순신", "Go server")
			_, err := srv.Login(a)
			rejected(t, err, "login refused", "the same answer twice")
			r.do(&h, "start", "이순신", NewKey().Text())
			check(t, r.try(nil, "answer", must(srv.Challenge(h))) == "server proof is wrong or made for another site", "client with a wrong key")

			// transactions
			for _, tx := range []string{`{"to":"김좌진","amount":500}`, `{"b":[1,{"d":null,"c":true}],"a":"/<&>\"\\\n\u0001\u007f\u2028é","가":-3,"\uffff":0,"😀":1}`, `[]`, `"x"`} {
				var v any
				must(0, json.Unmarshal([]byte(tx), &v))
				var text, token string
				r.do(&text, "canonical", tx)
				check(t, text == must(CanonicalTx(v)), "canonical: %s", text)
				r.do(&token, "sign_tx", key.Text(), tx)
				check(t, must(NewTxVerifier(nil).Accept(key, v, token)), "transaction signed in %s", lang)
			}
		})
	}
}

// Whole links with loss, reordering and replay, in both roles. Python also with ML-KEM-768 and its default suite.
func TestInteropLinkFrames(t *testing.T) {
	for _, c := range []struct{ lang, suite string }{{"python", ""}, {"python", SuiteHybrid}, {"python", SuiteX25519}, {"js", SuiteX25519}} {
		for _, role := range []string{"connect", "accept"} {
			t.Run(fmt.Sprintf("go %ss %s %s", role, c.lang, c.suite), func(t *testing.T) {
				t.Parallel()
				r, k := startRemote(t, c.lang), NewKey()
				l := must(newLink(k, "김좌진", "이순신", role == "connect"))
				if c.suite != "" {
					l.Suite = c.suite
				}
				var suite string
				theirs := map[string]string{"connect": "accept", "accept": "connect"}[role]
				if e := r.try(&suite, "link", theirs, k.Text(), "이순신", "김좌진", c.suite); strings.Contains(e, "ML-KEM") || c.suite == "" && suite == SuiteX25519 {
					missing(t, "a Python `cryptography` package with ML-KEM")
				}
				check(t, suite == l.Suite, "default suites differ: Go %s, %s %s", l.Suite, c.lang, suite)
				step := func(m []byte) []byte {
					var s *string
					r.do(&s, "step", hex.EncodeToString(m))
					if s == nil {
						return nil
					}
					return must(hex.DecodeString(*s))
				}
				var m []byte
				if role == "connect" {
					m = step(must(l.Hello()))
				} else {
					var s string
					r.do(&s, "hello")
					m = must(hex.DecodeString(s))
				}
				for m != nil {
					if m = must(l.Step(m)); m != nil {
						m = step(m)
					}
				}
				var session string
				r.do(&session, "session")
				check(t, session == l.Channel().Session(), "session")

				var in, out [][]byte
				for i := range 40 {
					var s string
					r.do(&s, "seal", fmt.Sprint("이순신 ", i))
					in = append(in, must(hex.DecodeString(s)))
					out = append(out, must(l.Channel().Seal(fmt.Append(nil, "김좌진 ", i))))
				}
				order := []int{39, 3, 1, 2, 30, 0, 17, 38} // the others are lost
				for _, i := range order {
					d, err := l.Channel().Open(in[i])
					check(t, err == nil && string(d) == fmt.Sprint("이순신 ", i), "received %d: %q %v", i, d, err)
					var s string
					r.do(&s, "open", hex.EncodeToString(out[i]))
					check(t, s == fmt.Sprint("김좌진 ", i), "sent %d: %q", i, s)
				}
				for _, i := range order {
					_, err := l.Channel().Open(in[i])
					rejected(t, err, "replay", "received twice")
					check(t, r.try(nil, "open", hex.EncodeToString(out[i])) == "replay", "sent twice")
				}
				bad := slices.Clone(out[20])
				bad[25] ^= 1
				check(t, r.try(nil, "open", hex.EncodeToString(bad)) == "forged", "altered frame sent")
				bad = slices.Clone(in[20])
				bad[25] ^= 1
				_, err := l.Channel().Open(bad)
				rejected(t, err, "forged", "altered frame received")
			})
		}
	}
}

// Whole meetings with Python, in both roles.
func TestInteropMeeting(t *testing.T) {
	type state struct {
		Ready, Alive bool
		Act, Data    string
		Planets      [2]string
	}
	for _, suite := range []string{SuiteX25519, SuiteHybrid} {
		for _, role := range []string{"request", "accept"} {
			t.Run(fmt.Sprintf("go %ss %s", role, suite), func(t *testing.T) {
				t.Parallel()
				const user, door, act, data = "이순신", "정문", "열기", `{"층":3}`
				r, k := startRemote(t, "python"), NewKey()
				var m *Meeting
				var e string
				if role == "request" {
					m = must(RequestMeeting(k, user, door, act, []byte(data)))
					e = r.try(nil, "meeting", "accept", k.Text(), door, user, act, "", suite)
				} else {
					m = must(AcceptMeeting(k, door, user, []string{act}))
					e = r.try(nil, "meeting", "request", k.Text(), user, door, act, data, suite)
				}
				if strings.Contains(e, "ML-KEM") {
					missing(t, "a Python `cryptography` package with ML-KEM")
				}
				check(t, e == "", "Python: %s", e)
				m.Suite = suite
				bin := func(op string, args ...any) []byte {
					t.Helper()
					var s *string
					r.do(&s, append([]any{op}, args...)...)
					if s == nil {
						return nil
					}
					return must(hex.DecodeString(*s))
				}

				var msg []byte
				n := 1
				if role == "request" {
					msg = bin("mstep", hex.EncodeToString(must(m.Start())))
					n++
				} else {
					msg = bin("mstart")
				}
				for msg != nil {
					if msg = must(m.Step(msg)); msg != nil {
						n++
						if msg = bin("mstep", hex.EncodeToString(msg)); msg != nil {
							n++
						}
					}
				}
				check(t, n == 7, "%d messages", n)
				both := func(alive bool) {
					t.Helper()
					var py state
					r.do(&py, "mstate")
					want := state{true, alive, act, data, m.Planets()}
					check(t, py == want, "Python: %+v, want %+v", py, want)
					check(t, m.Ready() && m.Alive() == alive && m.Act() == act && string(m.Data()) == data, "Go: %v %v %s %s", m.Ready(), m.Alive(), m.Act(), m.Data())
					check(t, len(want.Planets[0]) == 64 && len(want.Planets[1]) == 64 && want.Planets[0] != want.Planets[1], "planets: %v", want.Planets)
				}
				both(true)

				for i := range 3 {
					var s string
					r.do(&s, "hear", hex.EncodeToString(must(m.Say(fmt.Append(nil, "질문 ", i)))))
					check(t, s == fmt.Sprint("질문 ", i), "Python heard %q", s)
					d, err := m.Hear(bin("say", fmt.Sprint("대답 ", i)))
					check(t, err == nil && string(d) == fmt.Sprint("대답 ", i), "Go heard %q, %v", d, err)
				}
				both(true)

				// the accepting side has the last word: once Python, once Go
				if role == "request" {
					d, err := m.Hear(bin("finish", "완료"))
					check(t, err == nil && string(d) == "완료", "last message from Python: %q, %v", d, err)
				} else {
					var s string
					r.do(&s, "hear", hex.EncodeToString(must(m.Finish([]byte("완료")))))
					check(t, s == "완료", "last message from Go: %q", s)
				}
				both(false)
				_, err := m.Say(nil)
				check(t, Reason(err) == r.try(nil, "say", "") && Reason(err) == "the planets are gone", "after the end: %v", err)
			})
		}
	}
}

// 4,000 damaged inputs: Go must accept and refuse exactly what Python, PHP and JavaScript do.
func TestInteropFuzz(t *testing.T) {
	if testing.Short() {
		t.Skip("nothing concurrent here")
	}
	t.Parallel()
	for _, l := range languages[:3] {
		command(t, l, "", "")
	}
	c := command(t, "python", "../interop", "fuzz")
	c.Env = append(os.Environ(), "OSF_RUST_FUZZ="+must(os.Executable())) // the script takes any program here
	out, err := c.CombinedOutput()
	check(t, err == nil, "%v\n%s", err, out)
	t.Logf("%s(\"rust\" is the Go test program)", out)
}
