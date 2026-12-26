package osf

import (
	"encoding/hex"
	"strings"
	"testing"
)

const bank = "https://bank.example"

// act runs one whole act of a user with the server and returns the session it gives.
func act(t *testing.T, s *LoginServer, k *Key, user, site, name string, acts ...string) (string, error) {
	t.Helper()
	a, err := s.Meet(user, acts...)
	if err != nil {
		return "", err
	}
	b := must(RequestMeeting(k, user, site, name, nil))
	b.Suite = SuiteX25519
	if _, err := converse(b, a); err != nil {
		check(t, !must(s.Holds(a)), "holds after a failure")
		return "", err
	}
	check(t, must(s.Holds(a)), "holds")
	session, err := s.Session(a)
	must(b.Hear(must(a.Finish(nil))))
	_, after := s.Session(a)
	check(t, !a.Alive() && !b.Alive() && !must(s.Holds(a)) && after != nil, "nothing after the end")
	return session, err
}

func TestLoginByMeeting(t *testing.T) {
	hook := &hookStore{Store: &MemoryStore{}}
	s := NewLoginServer(NewKey(), hook)
	_, err := s.Meet("이순신", "login")
	check(t, err != nil && Reason(err) == "", "server without a site")
	s.Site = bank
	longest := strings.Repeat("가", 128)
	k, kl := must(s.Enroll("이순신")), must(s.Enroll(longest))
	check(t, must(s.WhoAmI(must(act(t, s, k, "이순신", bank, "login", "login")))) == "이순신", "login")
	check(t, must(s.WhoAmI(must(act(t, s, kl, longest, bank, "login", "login")))) == longest, "longest name")
	_, err = act(t, s, k, "이순신", bank, "transfer", "login", "transfer")
	rejected(t, err, "login refused", "another act gives no session")
	for _, c := range []struct {
		key                    *Key
		user, site, act, allow string
		reason                 string
	}{
		{NewKey(), "이순신", bank, "login", "login", "request not authentic"},
		{k, "김좌진", bank, "login", "login", "request not authentic"}, // unknown user: the same answer
		{k, "이순신", "https://evil.example", "login", "login", "wrong suite or identity"},
		{k, "이순신", bank, "transfer", "login", "act not allowed"},
	} {
		_, err := act(t, s, c.key, c.user, c.site, c.act, c.allow)
		rejected(t, err, c.reason, c.reason)
	}
	_, err = act(t, s, k, "이순신", bank, "login")
	rejected(t, err, "act not allowed", "no act named")
	for _, bad := range []string{"", "a|b", "a\nb", strings.Repeat("x", 129), "\xff", bank} {
		_, err := s.Meet(bad, "login")
		rejected(t, err, "malformed", bad)
	}
	_, plain := meet(t, k, "이순신", "정문", "login", "", nil)
	for _, m := range []*Meeting{plain, must(s.Meet("이순신", "login"))} { // not made by a server; not met yet
		_, err := s.Session(m)
		check(t, !must(s.Holds(m)) && err != nil, "session without a login")
	}

	// An act begun with the old key must not be carried out after the key was replaced or the user removed.
	begin := func(k *Key, name string) *Meeting {
		b, a := must(RequestMeeting(k, "이순신", bank, name, nil)), must(s.Meet("이순신", name))
		b.Suite = SuiteX25519
		must(converse(b, a))
		check(t, must(s.Holds(a)), "holds")
		return a
	}
	old, k2 := begin(k, "transfer"), NewKey()
	check(t, s.ReplaceKey("이순신", k2) == nil, "replace key")
	check(t, !must(s.Holds(old)) && old.Alive(), "does not hold with the old key")
	hook.before = func() { check(t, s.ReplaceKey("이순신", NewKey()) == nil, "replace during a login") }
	_, err = act(t, s, k2, "이순신", bank, "login", "login")
	rejected(t, err, "login refused", "key replaced while the session is stored")
	_, left, _ := hook.Get("sess", hook.id)
	check(t, hook.id != "" && !left, "session left behind")
	hook.before = nil
	k3 := NewKey()
	check(t, s.ReplaceKey("이순신", k3) == nil, "replace key")
	gone := begin(k3, "login")
	check(t, s.Remove("이순신") == nil && !must(s.Holds(gone)), "removed user")
	_, err = s.Session(gone)
	rejected(t, err, "login refused", "session of a removed user")
}

// The client is Python.
func TestInteropLoginByMeeting(t *testing.T) {
	for _, good := range []bool{true, false} {
		s, r := NewLoginServer(NewKey(), nil), startRemote(t, "python")
		s.Site = bank
		k := must(s.Enroll("이순신"))
		used := k
		if !good {
			used = NewKey()
		}
		r.do(nil, "meeting", "request", used.Text(), "이순신", bank, "login", "", SuiteX25519)
		a := must(s.Meet("이순신", "login"))
		var out *string
		r.do(&out, "mstart")
		var err error
		for out != nil && err == nil {
			var m []byte
			if m, err = a.Step(must(hex.DecodeString(*out))); m == nil {
				break
			}
			out = nil
			r.do(&out, "mstep", hex.EncodeToString(m))
		}
		if !good {
			rejected(t, err, "request not authentic", "wrong key")
			continue
		}
		check(t, err == nil && must(s.WhoAmI(must(s.Session(a)))) == "이순신", "login: %v", err)
		var text string
		r.do(&text, "hear", hex.EncodeToString(must(a.Finish([]byte("welcome")))))
		check(t, text == "welcome", "last message")
	}
}
