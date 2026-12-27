package osf

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func check(t *testing.T, ok bool, format string, a ...any) {
	t.Helper()
	if !ok {
		t.Errorf(format, a...)
	}
}

// group is sync.WaitGroup with the method Go, which Go 1.24 does not have.
type group struct{ sync.WaitGroup }

func (g *group) Go(f func()) {
	g.Add(1)
	go func() { defer g.Done(); f() }()
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func rejected(t *testing.T, err error, reason, what string) {
	t.Helper()
	check(t, err != nil && Reason(err) == reason, "%s: got %v, want %q", what, err, reason)
}

// Known answers shared by all languages.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../kat/vectors.json")
	if err != nil {
		missing(t, "../kat/vectors.json (run the tests from a checkout of the repository)")
	}
	var kat struct {
		Tags []struct {
			Key, Fingerprint, Nonce, Domain, Aad, State, StateKey, Tag string
			T                                                          int64
			Planet                                                     []string
		}
		Boxes  []struct{ Key, Aad, PlainSha256, Box string }
		Signed []struct{ Key, Data, Purpose, Token string }
		Tokens []struct {
			Token, Predict string
			T              int64
		}
		Frames []struct {
			DirKey, Token, DataHex, Frame string
			Type                          byte
			Seq                           uint64
			T                             int64
		}
		Tx []struct {
			Tx        any
			Canonical string
		}
	}
	if err := json.Unmarshal(raw, &kat); err != nil {
		t.Fatal(err)
	}
	for i, v := range kat.Tags {
		k := must(ParseKey(v.Key))
		p := k.s().planet
		check(t, k.Text() == v.Key && k.Fingerprint() == v.Fingerprint, "key %d", i)
		check(t, h16(p.lon, p.lat, p.az, p.wh, p.wv) == strings.Join(v.Planet, "|"), "planet %d", i)
		check(t, k.state(v.T) == v.State && hex.EncodeToString(k.stateKey(v.T)) == v.StateKey, "state %d", i)
		check(t, must(Tag(k, v.T, v.Nonce, v.Domain, v.Aad)) == v.Tag, "tag %d", i)
		check(t, VerifyTag(k, v.T, v.Nonce, v.Tag, v.Domain, v.Aad), "verify tag %d", i)
	}
	for i, v := range kat.Boxes {
		d, err := DecryptAAD(must(ParseKey(v.Key)), v.Box, v.Aad)
		check(t, err == nil && fmt.Sprintf("%x", sha256.Sum256(d)) == v.PlainSha256, "box %d: %v", i, err)
	}
	for i, v := range kat.Signed {
		check(t, VerifyFor(must(ParseKey(v.Key)), []byte(v.Data), v.Token, v.Purpose, 0), "signed %d", i)
	}
	for i, v := range kat.Tokens {
		k, err := parseToken(v.Token)
		check(t, err == nil && k.info() == v.Token && k.predict(v.T) == v.Predict, "token %d", i)
	}
	for i, v := range kat.Frames {
		d := direction{must(hex.DecodeString(v.DirKey)), must(parseToken(v.Token))}
		f := d.frame(v.Type, v.Seq, v.T, must(hex.DecodeString(v.DataHex)))
		check(t, hex.EncodeToString(f) == v.Frame, "frame %d", i)
	}
	for i, v := range kat.Tx {
		c, err := CanonicalTx(v.Tx)
		check(t, err == nil && c == v.Canonical, "tx %d: %s %v", i, c, err)
	}
	n := []int{len(kat.Tags), len(kat.Boxes), len(kat.Signed), len(kat.Tokens), len(kat.Frames), len(kat.Tx)}
	for _, x := range n {
		check(t, x > 0, "a group of vectors is empty: %v", n)
	}
	t.Logf("tags %d, boxes %d, signed %d, tokens %d, frames %d, tx %d", n[0], n[1], n[2], n[3], n[4], n[5])
}

func TestKeys(t *testing.T) {
	k := NewKey()
	text := k.Text()
	check(t, len(text) == 59 && must(ParseKey(text)).Fingerprint() == k.Fingerprint(), "round trip")
	tooLate := newKey(maxT+1, k.s().seed).Text()
	for _, bad := range []string{"", "osfk_", "osfk", text[5:], text[:58], text + "A", text + "\n", text + "=",
		"OSFK_" + text[5:], text[:20] + "\n" + text[20:], text[:20] + "+" + text[21:], tooLate} {
		_, err := ParseKey(bad)
		check(t, err == ErrInvalidKey, "accepted %q", bad)
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	k := NewKey()
	b, a := pair(t, k, SuiteHybrid)
	half, _ := ConnectLink(k, "b", "a")
	half.Hello()
	_, waiting, _ := run2(t, k, SuiteX25519, 3)
	mb, _ := meet(t, k, "b", "a", "x", "", nil)
	secrets := [][]byte{mb.ch.tx().key, mb.ch.rx().key, k.s().seed, a.tx().key, a.rx().key, waiting.s().prk, waiting.s().hsB, half.s().x.Bytes()}
	var sb strings.Builder
	for _, v := range []any{k, *k, []*Key{k}, map[string]Key{"k": *k}, struct{ K *Key }{k}, struct{ k Key }{*k}, struct{ k *Key }{k},
		a, b, half, waiting, mb, NewLoginServer(k, nil), NewLoginClient("이순신", k)} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%08b", "%o", "%c", "%U"} {
			fmt.Fprintf(&sb, f+"\n", v)
		}
	}
	js, _ := json.Marshal(struct{ K *Key }{k})
	sb.Write(js)
	_, err := ParseKey(k.Text() + "A")
	fmt.Fprintln(&sb, k.String(), k.GoString(), err)
	out := strings.ToLower(sb.String())
	for i, s := range secrets {
		for j, form := range []string{string(s), fmt.Sprintf("%x", s), strings.Trim(fmt.Sprint(s), "[]"), b64u(s)[2:40],
			strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", s), "[]byte{"), "}"), fmt.Sprintf("%08b", s)[1:80]} {
			check(t, !strings.Contains(out, strings.ToLower(form)), "secret %d was printed in form %d", i, j)
		}
	}
	check(t, !strings.Contains(out, strings.ToLower(k.Text()[20:])), "key text was printed")
	check(t, strings.Contains(out, k.Fingerprint()), "fingerprint missing")
}

func TestEncrypt(t *testing.T) {
	k := NewKey()
	for _, n := range []int{0, 1, 16, 100_000} {
		d := random(n)
		got, err := Decrypt(k, Encrypt(k, d))
		check(t, err == nil && bytes.Equal(got, d), "%d bytes: %v", n, err)
	}
	box := EncryptAAD(k, []byte("비밀 🌍"), "행 1")
	check(t, string(must(DecryptAAD(k, box, "행 1"))) == "비밀 🌍", "round trip")
	const wrong = "wrong key or altered data"
	_, err := Decrypt(k, box)
	rejected(t, err, wrong, "missing aad")
	_, err = DecryptAAD(NewKey(), box, "행 1")
	rejected(t, err, wrong, "wrong key")
	for _, bad := range []string{"", "osfe", "osfe...", box + ".", box + "\n", "osfs" + box[4:], box[:len(box)-1], strings.Replace(box, "osfe.", "osfe.0", 1),
		"osfe.9007199254740992." + strings.SplitN(box, ".", 3)[2], "osfe.1.AAAA." + strings.Split(box, ".")[3]} {
		_, err := DecryptAAD(k, bad, "행 1")
		check(t, Reason(err) != "", "accepted %q", bad)
	}
	everyChange(box, func(s string) {
		_, err := DecryptAAD(k, s, "행 1")
		check(t, Reason(err) != "", "accepted %q", s)
	})
}

// everyChange calls f with s changed at every position.
func everyChange(s string, f func(string)) {
	for i := range len(s) {
		for _, r := range "0A.\n" {
			if s[i] != byte(r) {
				f(s[:i] + string(r) + s[i+1:])
			}
		}
	}
}

func TestSign(t *testing.T) {
	k, d := NewKey(), []byte("pay 100")
	tok := Sign(k, d)
	check(t, Verify(k, d, tok), "good token")
	check(t, !Verify(k, []byte("pay 900"), tok) && !Verify(NewKey(), d, tok), "other data or key")
	check(t, !VerifyFor(k, d, tok, "tx", 0) && !VerifyFor(k, d, tok, "BAD", 0), "other purpose")
	everyChange(tok, func(s string) { check(t, !Verify(k, d, s), "accepted %q", s) })
	_, err := SignFor(k, d, "Not Valid")
	check(t, err != nil, "bad purpose")
	at := func(age int64) string { return must(signAt(k, "x", "data", nowMs()-age)) }
	check(t, Verify(k, []byte("x"), at(100_000)), "no age limit")
	check(t, VerifyFor(k, []byte("x"), at(50_000), "data", time.Minute), "young enough")
	check(t, !VerifyFor(k, []byte("x"), at(61_000), "data", time.Minute), "expired")
	check(t, VerifyFor(k, []byte("x"), at(-500), "data", time.Minute), "one second of tolerance")
	check(t, !VerifyFor(k, []byte("x"), at(-5000), "data", time.Minute), "from the future")
	for _, bad := range []struct {
		t             int64
		nonce, domain string
	}{{-1, "", "auth"}, {maxT + 1, "", "auth"}, {1, "a b", "auth"}, {1, strings.Repeat("a", 129), "auth"}, {1, "", ""}, {1, "", "A"}, {1, "", strings.Repeat("a", 33)}} {
		_, err := Tag(k, bad.t, bad.nonce, bad.domain, "")
		check(t, err != nil && !VerifyTag(k, bad.t, bad.nonce, "", bad.domain, ""), "accepted %+v", bad)
	}
}

func TestLockKey(t *testing.T) {
	if testing.Short() {
		t.Skip("600,000 rounds of SHA-256 are very slow with -race")
	}
	t.Parallel()
	k := NewKey()
	l := must(LockKey(k, "비번"))
	check(t, must(UnlockKey(l, "비번")).Text() == k.Text(), "round trip")
	_, err := UnlockKey(l, "비밀")
	rejected(t, err, "wrong password or altered data", "password")
	last := byte('A')
	if l[60] == last {
		last = 'B'
	}
	_, err = UnlockKey(l[:60]+string(last)+l[61:], "비번")
	rejected(t, err, "wrong password or altered data", "altered")
	for _, bad := range []string{"", "osfl", strings.Replace(l, "600000", "1", 1), strings.Replace(l, "600000", "0600000", 1), l + "=", l[:40]} {
		_, err := UnlockKey(bad, "비번")
		rejected(t, err, "malformed", bad)
	}
}

func TestTransactions(t *testing.T) {
	k, v := NewKey(), NewTxVerifier(nil)
	tx := map[string]any{"to": "김좌진", "amount": 5}
	tok := must(SignTx(k, tx))
	check(t, !must(v.Accept(k, map[string]any{"to": "김좌진", "amount": 6}, tok)), "altered")
	check(t, !must(v.Accept(NewKey(), tx, tok)), "wrong key")
	var wins atomic.Int32
	var wg group
	for range 20 {
		wg.Go(func() {
			if must(v.Accept(k, map[string]any{"amount": 5.0, "to": "김좌진"}, tok)) {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	check(t, wins.Load() == 1, "accepted %d times", wins.Load())
	old := must(signAt(k, must(CanonicalTx(tx)), "tx", nowMs()-61_000))
	check(t, !must(v.Accept(k, tx, old)), "expired")

	for in, want := range map[string]string{
		`{"b":1,"a":[null,true,{"z":-0,"y":"<&>\u2028\u007f"}]}`: "{\"a\":[null,true,{\"y\":\"<&>\u2028\u007f\",\"z\":0}],\"b\":1}",
		`{"\uffff":1,"😀":2,"\u0001\b\f":"/"}`:                    "{\"\\u0001\\b\\f\":\"/\",\"\uffff\":1,\"😀\":2}",
		`9007199254740991`:                                       "9007199254740991", `1e3`: "1000", `[]`: "[]", `{}`: "{}",
	} {
		for _, exact := range []bool{false, true} {
			d := json.NewDecoder(strings.NewReader(in))
			if exact {
				d.UseNumber()
			}
			var x any
			if err := d.Decode(&x); err != nil {
				t.Fatal(err)
			}
			got, err := CanonicalTx(x)
			check(t, err == nil && got == want, "%s: got %s, %v", in, got, err)
		}
	}
	check(t, must(CanonicalTx(map[string][]uint8{})) == "{}" && must(CanonicalTx([]int(nil))) == "null", "typed containers")
	loop := map[string]any{}
	loop["loop"] = loop
	for _, bad := range []any{1.5, int64(1 << 53), uint64(1 << 63), json.Number("1.5"), json.Number("x"), json.Number("499.99999999999999999"), json.Number("1e-400"), json.Number("1e999999999"), json.Number("0x10"), json.Number("1/1"), "\xff", []byte("x"), struct{ A int }{1},
		map[int]int{1: 1}, func() {}, loop, []any{map[string]any{"\xff": 1}}} {
		_, err := CanonicalTx(bad)
		check(t, err != nil, "accepted a %T", bad)
		_, err = SignTx(k, bad)
		check(t, err != nil, "signed a %T", bad)
	}
}

func TestLogin(t *testing.T) {
	srv := NewLoginServer(NewKey(), nil)
	key := must(srv.Enroll("이순신"))
	c := NewLoginClient("이순신", key)
	fresh := func() LoginAnswer { return must(c.Answer(must(srv.Challenge(c.Start())))) }

	a := fresh()
	var sessions sync.Map
	var wg group
	for range 20 {
		wg.Go(func() {
			if s, err := srv.Login(a); err == nil {
				sessions.Store(s, true)
			} else if Reason(err) != "login refused" {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	n, session := 0, ""
	sessions.Range(func(k, _ any) bool { n++; session = k.(string); return true })
	check(t, n == 1 && must(srv.WhoAmI(session)) == "이순신", "one answer gave %d sessions", n)

	refuse := func(what string, a LoginAnswer) {
		t.Helper()
		_, err := srv.Login(a)
		rejected(t, err, "login refused", what)
	}
	refuse("empty", LoginAnswer{})
	for what, change := range map[string]func(*LoginAnswer){
		"tag":     func(a *LoginAnswer) { a.Tag = strings.Repeat("0", 64) },
		"no tag":  func(a *LoginAnswer) { a.Tag = "" },
		"earlier": func(a *LoginAnswer) { a.Time -= 1 },
		"later":   func(a *LoginAnswer) { a.Time += 500 },
		"far":     func(a *LoginAnswer) { a.Time = -1 << 63 },
		"future":  func(a *LoginAnswer) { a.Time = 1<<63 - 1 },
	} {
		a := fresh()
		good := a
		change(&a)
		refuse(what, a)
		refuse("consumed by "+what, good)
	}
	a = fresh()
	srv.Delta = time.Millisecond
	time.Sleep(20 * time.Millisecond)
	refuse("expired", a)
	srv.Delta = 5 * time.Second

	// a server without the user's key
	fake := NewLoginServer(NewKey(), nil)
	_, err := c.Answer(must(fake.Challenge(c.Start())))
	check(t, errors.Is(err, ErrServerNotAuthentic), "fake server: %v", err)
	ch := must(srv.Challenge(c.Start()))
	ch.Nonce = "x"
	_, err = c.Answer(ch)
	check(t, errors.Is(err, ErrServerNotAuthentic), "malformed challenge: %v", err)
	_, err = c.Answer(ch)
	check(t, err != nil && !errors.Is(err, ErrServerNotAuthentic), "Answer without Start")
	old := must(srv.Challenge(c.Start()))
	c.Start()
	_, err = c.Answer(old)
	check(t, errors.Is(err, ErrServerNotAuthentic), "replayed challenge: %v", err)

	// unknown user: same shape, no login
	stranger := NewLoginClient("김좌진", key)
	ch, err = srv.Challenge(stranger.Start())
	check(t, err == nil && len(ch.Proof) == 64 && len(ch.ID) == 32, "unknown user is visible")
	_, err = stranger.Answer(ch)
	check(t, errors.Is(err, ErrServerNotAuthentic), "unknown user: %v", err)

	for _, h := range []LoginHello{{}, {"이순신", ""}, {"이순신", strings.Repeat("A", 64)}, {"", strings.Repeat("a", 64)},
		{strings.Repeat("가", 257), strings.Repeat("a", 64)}, {"\xff", strings.Repeat("a", 64)}} {
		_, err := srv.Challenge(h)
		rejected(t, err, "malformed", "hello")
	}
	_, err = srv.Challenge(LoginHello{strings.Repeat("가", 256), strings.Repeat("a", 64)})
	check(t, err == nil, "256 characters: %v", err)
	_, err = srv.Enroll("이순신")
	check(t, errors.Is(err, ErrAlreadyEnrolled), "takeover: %v", err)
	named := NewLoginServer(NewKey(), nil)
	named.Site = "https://example.com"
	for _, bad := range []string{"", "a|b", "a\nb", strings.Repeat("x", 129), "\xff", named.Site} {
		check(t, Reason(named.EnrollKey(bad, key)) == "malformed", "enrolled a name that could not log in: %q", bad)
	}
	check(t, named.EnrollKey(strings.Repeat("가", 128), key) == nil, "128 characters")

	second := must(srv.Login(fresh()))
	check(t, must(srv.Logout(session)) && !must(srv.Logout(session)) && !must(srv.Logout("x")), "logout")
	_, err = srv.WhoAmI(session)
	rejected(t, err, "not logged in", "after logout")
	third := must(srv.Login(fresh()))
	check(t, must(srv.LogoutEverywhere("이순신")) == 2, "logout everywhere")
	for _, s := range []string{second, third, "", "x"} {
		_, err = srv.WhoAmI(s)
		rejected(t, err, "not logged in", "after logout everywhere")
	}
	srv.SessionTTL = 10 * time.Millisecond
	session = must(srv.Login(fresh()))
	time.Sleep(20 * time.Millisecond)
	_, err = srv.WhoAmI(session)
	rejected(t, err, "not logged in", "expired session")
	a = fresh()
	check(t, must(srv.IsEnrolled("이순신")) && srv.Remove("이순신") == nil && !must(srv.IsEnrolled("이순신")), "remove")
	refuse("removed user", a)
}

// hookStore runs a function before a session is stored.
type hookStore struct {
	Store
	before func()
	id     string
}

func (h *hookStore) Put(kind, id, val string, ttl time.Duration, group string) error {
	if kind == "sess" && h.before != nil {
		h.before()
		h.id = id
	}
	return h.Store.Put(kind, id, val, ttl, group)
}

// A new key comes in one step, and a login with the old key that is under way at that moment leaves no session.
func TestReplaceKey(t *testing.T) {
	hook := &hookStore{Store: &MemoryStore{}}
	srv := NewLoginServer(NewKey(), hook)
	login := func(k *Key) (string, error) {
		c := NewLoginClient("이순신", k)
		a, err := c.Answer(must(srv.Challenge(c.Start())))
		if err != nil {
			return "", err
		}
		return srv.Login(a)
	}
	k1, k2 := must(srv.Enroll("이순신")), NewKey()
	first := must(login(k1))
	check(t, srv.ReplaceKey("이순신", k2) == nil, "replace key")
	_, err := srv.WhoAmI(first)
	rejected(t, err, "not logged in", "session of the old key")
	_, err = login(k1)
	check(t, err != nil, "old key")
	check(t, must(srv.WhoAmI(must(login(k2)))) == "이순신", "new key")
	check(t, srv.ReplaceKey("김좌진", k2) != nil && !must(srv.IsEnrolled("김좌진")), "unknown user")
	hook.before = func() { check(t, srv.ReplaceKey("이순신", NewKey()) == nil, "replace during a login") }
	_, err = login(k2)
	rejected(t, err, "login refused", "key replaced during a login")
	_, ok, err := hook.Get("sess", hook.id)
	check(t, hook.id != "" && !ok && err == nil, "session left behind")
}

func TestLoginHTTP(t *testing.T) {
	srv := NewLoginServer(NewKey(), nil)
	key := must(srv.Enroll("이순신"))
	mux := http.NewServeMux()
	mux.HandleFunc("POST /challenge", func(w http.ResponseWriter, r *http.Request) {
		var h LoginHello
		json.NewDecoder(r.Body).Decode(&h)
		c, err := srv.Challenge(h)
		if err != nil {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(c)
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var a LoginAnswer
		json.NewDecoder(r.Body).Decode(&a)
		s, err := srv.Login(a)
		if err != nil {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"session": s})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	srv.Site = ts.URL
	ctx := context.Background()
	var reply struct{ Session string }
	err := NewLoginClient("이순신", key).Login(ctx, nil, ts.URL+"/challenge", ts.URL+"/login", &reply)
	check(t, err == nil && must(srv.WhoAmI(reply.Session)) == "이순신", "login: %v", err)
	err = NewLoginClient("이순신", NewKey()).Login(ctx, nil, ts.URL+"/challenge", ts.URL+"/login", nil)
	check(t, errors.Is(err, ErrServerNotAuthentic), "wrong key: %v", err)
	err = NewLoginClient("", key).Login(ctx, nil, ts.URL+"/challenge", ts.URL+"/login", nil)
	rejected(t, err, "login refused (HTTP 403)", "HTTP error")

	// a site that forwards every message between the user and the real server
	relay := strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)
	err = NewLoginClient("이순신", key).Login(ctx, nil, relay+"/challenge", relay+"/login", &reply)
	check(t, errors.Is(err, ErrServerNotAuthentic), "relayed login: %v", err)
	for in, want := range map[string]string{"HTTPS://Example.com:443/a": "https://example.com", "http://example.com:8080": "http://example.com:8080", "https://[::1]:8443/x": "https://[::1]:8443"} {
		check(t, must(origin(in)) == want, "origin of %s", in)
	}
}

func TestMemoryStore(t *testing.T) {
	var s MemoryStore
	s.Put("k", "short", "1", 5*time.Millisecond, "")
	s.Put("k", "long", "2", time.Hour, "g")
	s.Put("other", "long", "3", 0, "g")
	check(t, !must(s.Add("k", "long", "x", 0, "")), "add over a live entry")
	time.Sleep(10 * time.Millisecond)
	_, ok, _ := s.Get("k", "short")
	check(t, !ok && must(s.Add("k", "short", "4", 5*time.Millisecond, "")), "expired entry counts as absent")
	time.Sleep(10 * time.Millisecond)
	_, ok, _ = s.Take("k", "short")
	check(t, !ok, "take expired")
	s.Put("k", "short", "5", time.Nanosecond, "")
	time.Sleep(time.Millisecond)
	s.Purge()
	check(t, len(s.m) == 2 && must(s.DeleteGroup("k", "g")) == 1 && len(s.m) == 1, "purge and delete group")
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

func links(t testing.TB, k *Key, suite string) (b, a *Link) {
	b, a = must(ConnectLink(k, "기지", "drone-7")), must(AcceptLink(k, "drone-7", "기지"))
	a.Suite, b.Suite = suite, suite
	return
}

// run passes n messages and returns the last one, which has not been delivered.
func run(b, a *Link, n int) (msg []byte, to *Link, err error) {
	msg, err = b.Hello()
	to, from := a, b
	for i := 1; i < n && err == nil; i++ {
		msg, err = to.Step(msg)
		to, from = from, to
	}
	return
}

func pair(t testing.TB, k *Key, suite string) (b, a *Channel) {
	t.Helper()
	lb, la := links(t, k, suite)
	m, to, err := run(lb, la, 6)
	if err != nil {
		t.Fatal(err)
	}
	if m, err = to.Step(m); err != nil || m != nil {
		t.Fatal(m, err)
	}
	if c := lb.Channel(); c != nil { // both clocks in the same second, and the life of an hour
		if left := c.Expires().Sub(c.Time()); time.Since(c.Time()).Abs() > 5*time.Second || left < 59*time.Minute || left > 61*time.Minute {
			t.Fatal("time and end of the channel", c.Time(), c.Expires())
		}
	}
	if lb.Channel() == nil || la.Channel() == nil || lb.Channel().Session() != la.Channel().Session() {
		t.Fatal("no common channel")
	}
	return lb.Channel(), la.Channel()
}

func eachSuite(t *testing.T, f func(t *testing.T, suite string)) {
	for _, s := range []string{SuiteX25519, SuiteHybrid} {
		t.Run(s, func(t *testing.T) { t.Parallel(); f(t, s) })
	}
}

func TestLink(t *testing.T) {
	eachSuite(t, func(t *testing.T, suite string) {
		k := NewKey()
		b, a := pair(t, k, suite)
		// loss, reordering and replay, both directions at once
		var wg group
		for _, d := range [][2]*Channel{{a, b}, {b, a}} {
			wg.Go(func() {
				frames := make([][]byte, 900)
				for i := range frames {
					frames[i] = must(d[0].SealTyped(byte(i), fmt.Appendf(nil, "m%d", i)))
				}
				order := rand.Perm(len(frames))[:700] // the rest is lost
				for _, i := range order {
					typ, data, err := d[1].OpenTyped(frames[i])
					check(t, err == nil && typ == byte(i) && string(data) == fmt.Sprintf("m%d", i), "frame %d: %v", i, err)
				}
				for _, i := range order {
					_, err := d[1].Open(frames[i])
					rejected(t, err, "replay", "second time")
				}
			})
		}
		wg.Wait()

		// the same frame in many goroutines
		f := must(a.Seal([]byte("once")))
		var wins atomic.Int32
		for range 50 {
			wg.Go(func() {
				if _, err := b.Open(f); err == nil {
					wins.Add(1)
				}
			})
		}
		wg.Wait()
		check(t, wins.Load() == 1, "one frame accepted %d times", wins.Load())

		// frames made in many goroutines have different numbers
		for range 50 {
			wg.Go(func() {
				_, err := b.Open(must(a.Seal(nil)))
				check(t, err == nil, "concurrent use: %v", err)
			})
		}
		wg.Wait()

		f = must(a.Seal([]byte("왼쪽으로")))
		_, err := a.Open(f)
		rejected(t, err, "forged", "reflection")
		c, _ := pair(t, k, suite)
		_, err = c.Open(f)
		rejected(t, err, "forged", "frame of another link")
		for i := range f {
			g := bytes.Clone(f)
			g[i] ^= 1
			_, err := b.Open(g)
			check(t, Reason(err) != "", "byte %d changed: %v", i, err)
			_, err = b.Open(f[:i])
			check(t, Reason(err) != "", "cut at %d: %v", i, err)
		}
		_, err = b.Open(f)
		check(t, err == nil, "bad frames must not disturb good ones: %v", err)
	})
}

func TestChannelLimits(t *testing.T) {
	b, a := pair(t, NewKey(), SuiteX25519)
	first, second := must(a.Seal(nil)), must(a.Seal(nil))
	for range window - 1 {
		must(a.Seal(nil))
	}
	last := must(a.Seal(nil)) // number window+1
	_, err := b.Open(last)
	check(t, err == nil, "jump: %v", err)
	_, err = b.Open(first)
	rejected(t, err, "replay", "outside the window")
	_, err = b.Open(second)
	rejected(t, err, "replay", "just outside the window")
	third := a.tx().frame(0, 2, a.now(), nil)
	_, err = b.Open(third)
	check(t, err == nil, "oldest in the window: %v", err)
	_, err = b.Open(a.tx().frame(0, maxFrames, a.now(), nil))
	rejected(t, err, "replay", "number too large")
	for _, dt := range []int64{-2100, 5000, maxT} {
		_, err = b.Open(a.tx().frame(0, 5000, a.now()+dt, nil))
		rejected(t, err, "stale", "time")
	}
	a.seq = maxFrames
	_, err = a.Seal(nil)
	check(t, err == ErrChannelExpired, "frame numbers used up: %v", err)

	f := must(b.Seal(nil))
	a.expires = a.now()
	_, err = a.Open(f)
	rejected(t, err, "expired", "open")
	b.Close()
	_, err = b.Seal(nil)
	check(t, err == ErrChannelExpired, "seal after close: %v", err)
	_, err = b.Open(last)
	rejected(t, err, "expired", "open after close")
}

func TestHandshakeAttacks(t *testing.T) {
	k := NewKey()
	eachSuite(t, func(t *testing.T, suite string) {
		for n := 1; n <= 6; n++ {
			t.Run(fmt.Sprintf("altered message %d", n), func(t *testing.T) {
				t.Parallel()
				m, _, _ := run2(t, k, suite, n)
				step := 1 + len(m)/150
				for i := 0; i < len(m); i += step {
					m, to, _ := run2(t, k, suite, n)
					if i >= len(m) {
						break
					}
					m[i] ^= 1 << rand.IntN(7)
					_, err := to.Step(m)
					check(t, Reason(err) != "" && to.Channel() == nil, "position %d of %d accepted: %v", i, len(m), err)
					_, err = to.Step(m)
					rejected(t, err, "handshake already failed", "after a failure")
				}
			})
			t.Run(fmt.Sprintf("message %d of another handshake", n), func(t *testing.T) {
				_, to, _ := run2(t, k, suite, n)
				other, _, _ := run2(t, k, suite, n)
				_, err := to.Step(other)
				check(t, (Reason(err) == "") == (n == 1), "%v", err) // message 1 alone starts a handshake, but it cannot finish
			})
			t.Run(fmt.Sprintf("junk instead of message %d", n), func(t *testing.T) {
				for _, junk := range []string{"", "{}", "null", "[]", "5", `{"m":5,"tag":[]}`, `{"m":"1|||||","tag":""}`, `{"m":"1|||","box":""}`, "00", "zz", "\xff", strings.Repeat("ab", 40)} {
					_, to, _ := run2(t, k, suite, n)
					_, err := to.Step([]byte(junk))
					check(t, Reason(err) != "", "accepted %q: %v", junk, err)
				}
			})
		}
	})
}

func run2(t *testing.T, k *Key, suite string, n int) ([]byte, *Link, *Link) {
	t.Helper()
	b, a := links(t, k, suite)
	m, to, err := run(b, a, n)
	if err != nil {
		t.Fatal(err)
	}
	return m, to, b
}

func TestHandshakeRules(t *testing.T) {
	k := NewKey()
	hello := func(key *Key, me, peer, suite string) []byte {
		l := must(ConnectLink(key, me, peer))
		l.Suite = suite
		return must(l.Hello())
	}
	for _, c := range []struct {
		what, reason string
		msg          []byte
	}{
		{"wrong key", "request not authentic", hello(NewKey(), "b", "a", SuiteHybrid)},
		{"wrong sender", "wrong suite or identity", hello(k, "c", "a", SuiteHybrid)},
		{"wrong receiver", "wrong suite or identity", hello(k, "b", "c", SuiteHybrid)},
		{"downgrade", "wrong suite or identity", hello(k, "b", "a", SuiteX25519)},
	} {
		_, err := must(AcceptLink(k, "a", "b")).Step(c.msg)
		rejected(t, err, c.reason, c.what)
	}

	// public keys that would give a known shared secret, or that are not valid, sent by someone who has the key
	for what, pk := range map[string]string{"zero": strings.Repeat("00", 32), "one": "01" + strings.Repeat("00", 31), "short": "00", "none": ""} {
		m1 := "1|X25519|a|b|n|5|" + pk
		msg := must(json.Marshal(map[string]string{"m": m1, "tag": must(Tag(k, 5, "n", "link1", shaHex(m1)))}))
		l := must(AcceptLink(k, "a", "b"))
		l.Suite = SuiteX25519
		_, err := l.Step(msg)
		rejected(t, err, "malformed", "public key "+what)
	}
	m1 := "1|X25519MLKEM768|a|b|n|5|09" + strings.Repeat("00", 31) + strings.Repeat("ff", 1184)
	_, err := must(AcceptLink(k, "a", "b")).Step(must(json.Marshal(map[string]string{"m": m1, "tag": must(Tag(k, 5, "n", "link1", shaHex(m1)))})))
	rejected(t, err, "malformed", "ML-KEM key out of range")

	for _, id := range [][2]string{{"", "a"}, {"a", ""}, {"a", "a"}, {"a|", "b"}, {"a", "b\n"}, {strings.Repeat("가", 129), "b"}, {"\xff", "b"}} {
		_, e1 := ConnectLink(k, id[0], id[1])
		_, e2 := AcceptLink(k, id[0], id[1])
		check(t, e1 != nil && e2 != nil, "ids %q accepted", id)
	}

	// wrong order of calls does not destroy a link
	b, a := links(t, k, SuiteHybrid)
	_, err = a.Hello()
	check(t, err != nil, "Hello on the accepting side")
	_, err = b.Step(nil)
	check(t, err != nil && Reason(err) == "", "Step before Hello: %v", err)
	m := must(b.Hello())
	_, err = b.Hello()
	check(t, err != nil, "second Hello")
	for to, from := a, b; m != nil; to, from = from, to {
		m = must(to.Step(m))
	}
	_, err = a.Step(nil)
	check(t, err != nil && Reason(err) == "" && a.Channel() != nil, "Step after the end: %v", err)
	check(t, a.RTT() >= 0 && b.RTT() >= 0 && a.s == nil && b.s == nil, "end state")
	b.Suite = "none"
	c := must(ConnectLink(k, "a", "b"))
	c.Suite = "none"
	_, err = c.Hello()
	check(t, err != nil, "unknown suite")

	// too slow
	msg, to, _ := run2(t, k, SuiteX25519, 3)
	to.s().start = to.s().start.Add(-31 * time.Second)
	_, err = to.Step(msg)
	rejected(t, err, "handshake took too long", "timeout")

	// relay: every message arrives 15 ms late
	for _, limit := range []time.Duration{time.Millisecond, 10 * time.Second} {
		b, a := links(t, k, SuiteX25519)
		b.MaxRTT = limit
		m, err := b.Hello()
		for to, from := a, b; m != nil && err == nil; to, from = from, to {
			time.Sleep(15 * time.Millisecond)
			m, err = to.Step(m)
		}
		if limit == time.Millisecond {
			rejected(t, err, "round trip too long (possible relay)", "relay")
		} else {
			check(t, err == nil && b.RTT() >= 30*time.Millisecond, "slow link: %v, %v", err, b.RTT())
			diff := b.Channel().now() - a.Channel().now()
			limit := b.RTT().Milliseconds()/2 + 5
			check(t, diff >= -limit && diff <= limit, "link time differs by %d ms, round trip %v", diff, b.RTT())
		}
	}

	// a prediction from the future or the past is refused
	for _, dt := range []int64{-1, 1000} {
		_, to, _ := run2(t, k, SuiteX25519, 3)
		s := to.s()
		t2 := s.tokenA.t1 + dt
		_, err := to.Step(s.seal(s.hsB, 3, dec(t2)+"|"+s.tokenA.predict(t2)))
		rejected(t, err, "prediction does not match", "prediction time")
	}
}

// Every new token must be a valid one, also at the edges of the floating-point part.
func TestTokens(t *testing.T) {
	seen := map[string]bool{}
	for i := range 2000 {
		k := newToken(NewKey(), fmt.Sprint(i), int64(i))
		p, err := parseToken(k.info())
		check(t, err == nil && *p == *k && k.wh&1 == 1 && k.wv&1 == 1 && !seen[k.addr], "token %d: %v", i, err)
		check(t, k.lat <= 1<<62 || k.lat >= 3<<62, "latitude %x", k.lat)
		seen[k.addr] = true
	}
}

// The code in README.md is the code in example_test.go, which is compiled and run.
func TestReadme(t *testing.T) {
	squeeze := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	ex := squeeze(string(must(os.ReadFile("example_test.go"))))
	n := 0
	for i, part := range strings.Split(string(must(os.ReadFile("README.md"))), "```") {
		if code, ok := strings.CutPrefix(part, "go\n"); ok && i%2 == 1 {
			n++
			check(t, strings.Contains(ex, squeeze(code)), "README block not in example_test.go:\n%s", code)
		}
	}
	check(t, n >= 4, "only %d code blocks", n)
}

// Found by a review: hostile data gives false, old entries are removed, no overflow, and a removed user does not come back.
func TestTransactionLimits(t *testing.T) {
	k, st := NewKey(), &countedStore{Store: &MemoryStore{}}
	v := NewTxVerifier(st)
	tok := must(SignTx(k, map[string]any{"a": 1}))
	for _, bad := range []any{map[string]any{"a": 1.5}, map[int]int{1: 2}, "\xff", struct{}{}, []byte{1}} {
		check(t, !must(v.Accept(k, bad, tok)), "accepted %v", bad)
	}
	for i := range 3 {
		tx := map[string]any{"i": i}
		check(t, must(v.Accept(k, tx, must(SignTx(k, tx)))), "refused")
	}
	check(t, st.purged == 1, "purged %d times", st.purged)
	v.MaxAge = math.MaxInt64
	_, err := v.Accept(k, map[string]any{"a": 1}, tok)
	check(t, err != nil, "endless age")
	p := must(NewStoragePlanet(1, time.Hour, "ET"))
	p.packed, p.life = true, 1000*365*24*3600*1000
	q, err := LoadStoragePlanet(k, must(p.Save(k)))
	check(t, err == nil && q.Alive(), "a life of 1000 years: %v", err)
	s := NewLoginServer(k, nil)
	for range 300 {
		must(s.Enroll("a"))
		done := make(chan bool)
		go func() { s.ReplaceKey("a", NewKey()); done <- true }()
		check(t, s.Remove("a") == nil, "remove")
		<-done
		check(t, !must(s.IsEnrolled("a")), "a removed user came back")
	}
}

type countedStore struct {
	Store
	purged int
}

func (s *countedStore) Purge() error { s.purged++; return s.Store.Purge() }
