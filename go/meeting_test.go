package osf

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// converse passes messages until there is none or one is refused, and returns those that were made.
func converse(b, a *Meeting) (log [][]byte, err error) {
	m, err := b.Start()
	for to, from := a, b; m != nil && err == nil; to, from = from, to {
		log = append(log, m)
		m, err = to.Step(m)
	}
	return log, err
}

// meet returns both sides of a new meeting: the requesting one and the accepting one.
func meet(t testing.TB, k *Key, me, peer, act, data string, set func(*Meeting)) (b, a *Meeting) {
	t.Helper()
	b, a = must(RequestMeeting(k, me, peer, act, []byte(data))), must(AcceptMeeting(k, peer, me, []string{act}))
	if set != nil {
		set(b)
		set(a)
	}
	if log, err := converse(b, a); err != nil || len(log) != 7 {
		t.Fatalf("%d messages, %v", len(log), err)
	}
	return
}

// later moves the clocks of the meetings forward without waiting.
func later(d time.Duration, ms ...*Meeting) {
	for _, m := range ms {
		m.heard = m.heard.Add(-d)
		if m.ch != nil {
			m.ch.start = m.ch.start.Add(-d)
		}
	}
}

func gone(t *testing.T, m *Meeting, what string) {
	t.Helper()
	check(t, !m.Alive() && m.link == nil && m.ch == nil, "%s: something is left", what)
	_, e1 := m.Start()
	_, e2 := m.Step(nil)
	_, e3 := m.Say(nil)
	_, e4 := m.Hear(nil)
	_, e5 := m.Finish(nil)
	for _, err := range []error{e1, e2, e3, e4, e5} {
		rejected(t, err, "the planets are gone", what)
	}
}

func TestMeetingPlanets(t *testing.T) {
	eachSuite(t, func(t *testing.T, suite string) {
		k, set := NewKey(), func(m *Meeting) { m.Suite = suite }
		var ms [3][2]*Meeting
		ms[0][0], ms[0][1] = meet(t, NewKey(), "이순신", "김좌진", "대화", "", set)
		ms[1][0], ms[1][1] = meet(t, k, "이순신", "정문", "열기", "", set)
		ms[2][0], ms[2][1] = meet(t, k, "이순신", "정문", "열기", "", set)
		seen := map[string]bool{}
		for _, m := range ms {
			b, a := m[0], m[1]
			check(t, b.Planets() == a.Planets() && a.Ready() && b.Ready() && a.Alive() && b.Alive(), "state after the start")
			for _, p := range b.Planets() {
				seen[p] = len(p) == 64
			}
		}
		check(t, len(seen) == 6 && !seen[""], "planets: %v", seen)
		f := must(ms[1][0].Say([]byte("x")))
		for _, other := range []*Meeting{ms[0][1], ms[2][1]} {
			_, err := other.Hear(f)
			rejected(t, err, "forged", "message of another meeting")
			check(t, other.Alive(), "a wrong message ended somebody else's act")
		}
		check(t, string(must(ms[1][1].Hear(f))) == "x", "right meeting")
	})
}

func TestMeetingOneUse(t *testing.T) {
	eachSuite(t, func(t *testing.T, suite string) {
		b, a := meet(t, NewKey(), "이순신", "은행", "송금", `{"amount":500}`, func(m *Meeting) { m.Suite = suite })
		check(t, a.Act() == "송금" && string(a.Data()) == `{"amount":500}`, "request: %s %s", a.Act(), a.Data())
		_, err := a.Step(nil)
		check(t, err != nil && Reason(err) == "" && a.Alive(), "Step after the start: %v", err)
		spare := must(b.Say([]byte("again")))
		done := must(a.Finish([]byte("완료")))
		gone(t, a, "after Finish")
		check(t, string(must(b.Hear(done))) == "완료", "last message")
		gone(t, b, "after the last message")
		_, err = a.Hear(spare)
		rejected(t, err, "the planets are gone", "message after the end")
		_, err = b.Hear(done)
		rejected(t, err, "the planets are gone", "last message again")
		check(t, a.Planets() == b.Planets() && a.Planets()[0] != "" && a.Ready() && a.Act() == "송금", "what stays readable")
	})
}

func TestMeetingNothingIsKept(t *testing.T) {
	for what, stop := range map[string]func(b, a *Meeting){
		"final message": func(b, a *Meeting) { must(b.Hear(must(a.Finish(nil)))) },
		"End":           func(b, a *Meeting) { a.End(); b.End(); b.End() },
		"idle":          func(b, a *Meeting) { later(61*time.Second, a, b); a.Alive(); b.Say(nil) },
	} {
		b, a := meet(t, NewKey(), "b", "a", "x", "", nil)
		cs := []*Channel{b.ch, a.ch}
		var keys [][]byte
		var toks []*planetToken
		for _, c := range cs {
			keys = append(keys, c.tx().key, c.rx().key)
			toks = append(toks, c.tx().tok, c.rx().tok)
		}
		stop(b, a)
		gone(t, b, what)
		gone(t, a, what)
		for i := range keys {
			check(t, bytes.Equal(keys[i], make([]byte, 32)), "%s: key %d is not cleared", what, i)
			check(t, *toks[i] == planetToken{}, "%s: planet %d is not cleared", what, i)
		}
		for _, c := range cs {
			check(t, c.tx == nil && c.rx == nil, "%s: the channel still works", what)
		}
	}
}

func TestMeetingTime(t *testing.T) {
	k := NewKey()
	b, a := meet(t, k, "이순신", "김좌진", "대화", "", nil)
	planets := b.Planets()
	for i := range 1800 { // 30 minutes, one message a second each way
		msg := fmt.Append(nil, i)
		check(t, bytes.Equal(must(a.Hear(must(b.Say(msg)))), msg) && bytes.Equal(must(b.Hear(must(a.Say(msg)))), msg), "message %d", i)
		later(time.Second, a, b)
	}
	check(t, a.Planets() == planets && b.Planets() == planets, "the planets changed")
	late := must(b.Say([]byte("late")))
	later(58*time.Second, a, b)
	check(t, a.Alive() && b.Alive(), "ended too early")
	later(3*time.Second, a, b) // the other side was silent for 62 seconds
	_, err := a.Hear(late)
	rejected(t, err, "the planets are gone", "late message")
	gone(t, a, "idle")

	b, a = meet(t, k, "b", "a", "x", "", func(m *Meeting) { m.Idle, m.Active = 0, 5*time.Minute })
	later(299*time.Second, a, b)
	check(t, a.Alive() && b.Alive(), "ended before the active time, without an idle limit")
	later(2*time.Second, a, b)
	gone(t, a, "active time")
	gone(t, b, "active time")

	// the time limits also hold between the handshake and the request
	b, a = must(RequestMeeting(k, "b", "a", "x", nil)), must(AcceptMeeting(k, "a", "b", []string{"x"}))
	m := must(b.Start())
	for to, from := a, b; !b.Ready(); to, from = from, to {
		m = must(to.Step(m))
	}
	later(61*time.Second, a)
	_, err = a.Step(m)
	rejected(t, err, "the planets are gone", "request after the idle limit")

	// a handshake that takes too long
	b, a = must(RequestMeeting(k, "b", "a", "x", nil)), must(AcceptMeeting(k, "a", "b", []string{"x"}))
	m = must(a.Step(must(b.Start())))
	b.link.s().start = b.link.s().start.Add(-31 * time.Second)
	_, err = b.Step(m)
	rejected(t, err, "handshake took too long", "timeout")
	gone(t, b, "timeout")
}

func TestMeetingRecorded(t *testing.T) {
	eachSuite(t, func(t *testing.T, suite string) {
		k := NewKey()
		b, a := must(RequestMeeting(k, "b", "a", "open", nil)), must(AcceptMeeting(k, "a", "b", []string{"open"}))
		b.Suite, a.Suite = suite, suite
		log := must(converse(b, a))
		check(t, len(log) == 7, "%d messages", len(log))
		door := must(AcceptMeeting(k, "a", "b", []string{"open"}))
		door.Suite = suite
		must(door.Step(log[0])) // anybody can repeat the first message
		_, err := door.Step(log[2])
		rejected(t, err, "handshake failed", "recorded message")
		check(t, !door.Ready(), "ready")
		gone(t, door, "recorded meeting")
	})
}

func TestMeetingWrongPartnerOrAct(t *testing.T) {
	k := NewKey()
	for _, c := range []struct {
		key             *Key
		me, act, reason string
	}{
		{NewKey(), "b", "open", "request not authentic"},
		{k, "c", "open", "wrong suite or identity"},
		{k, "b", "admin", "act not allowed"},
	} {
		b, a := must(RequestMeeting(c.key, c.me, "a", c.act, nil)), must(AcceptMeeting(k, "a", "b", []string{"open"}))
		_, err := converse(b, a)
		rejected(t, err, c.reason, c.reason)
		check(t, !a.Ready() && a.Act() == "", "%s: ready", c.reason)
		gone(t, a, c.reason)
	}
}

// Message 7 from a program that has the key but does not follow the rules.
func TestMeetingBadRequest(t *testing.T) {
	k := NewKey()
	open := func() (*Channel, *Meeting) {
		l, a := must(ConnectLink(k, "b", "a")), must(AcceptMeeting(k, "a", "b", []string{"x", "", "\xff", strings.Repeat("x", 65)}))
		m := must(l.Hello())
		for l.Channel() == nil {
			m = must(l.Step(must(a.Step(m))))
		}
		return l.Channel(), a
	}
	for _, c := range []struct {
		typ  byte
		data string
	}{{0, "\x01x"}, {2, "\x01x"}, {3, "\x01x"}, {1, ""}, {1, "\x00"}, {1, "\x02x"}, {1, "\x01\xff"}, {1, "\x41" + strings.Repeat("x", 65)}} {
		ch, a := open()
		_, err := a.Step(must(ch.SealTyped(c.typ, []byte(c.data))))
		rejected(t, err, "malformed", fmt.Sprintf("type %d, %q", c.typ, c.data))
		check(t, !a.Ready(), "ready after type %d, %q", c.typ, c.data)
		gone(t, a, "bad request")
	}

	// a forged request does not disturb the right one
	ch, a := open()
	good := must(ch.SealTyped(1, []byte("\x01xdata")))
	bad := bytes.Clone(good)
	bad[20] ^= 1
	_, err := a.Step(bad)
	rejected(t, err, "forged", "altered request")
	_, err = a.Hear(good)
	check(t, err == errNotMet, "Hear before the request: %v", err)
	out, err := a.Step(good)
	check(t, out == nil && err == nil && a.Ready() && a.Act() == "x" && string(a.Data()) == "data", "request: %v", err)
}

func TestMeetingGarbage(t *testing.T) {
	b, a := meet(t, NewKey(), "b", "a", "x", "", nil)
	refused := func(msg []byte, reason string) {
		t.Helper()
		_, err := a.Hear(msg)
		rejected(t, err, reason, "refused message")
		check(t, a.Alive(), "ended by a message that is %s", reason)
	}
	for range 200 {
		_, err := a.Hear(random(60))
		check(t, Reason(err) != "", "garbage accepted")
	}
	f := must(b.Say([]byte("still here")))
	bad := bytes.Clone(f)
	bad[1] = frameFinal // the type is authenticated
	refused(bad, "forged")
	refused(nil, "malformed")
	check(t, string(must(a.Hear(f))) == "still here", "good message after bad ones")
	refused(f, "replay")
	refused(must(b.ch.SealTyped(frameAct, []byte("\x01x"))), "malformed")
	refused(must(b.ch.SealTyped(3, nil)), "malformed")
	f = must(b.Say(nil))
	later(3*time.Second, a, b)
	refused(f, "stale")
	check(t, b.Alive(), "requesting side ended")
}

func TestMeetingMisuse(t *testing.T) {
	k := NewKey()
	for _, act := range []string{"", strings.Repeat("가", 22), "\xff"} {
		_, err := RequestMeeting(k, "b", "a", act, nil)
		check(t, err != nil, "act %q accepted", act)
	}
	_, e1 := RequestMeeting(k, "a", "a", "x", nil)
	_, e2 := AcceptMeeting(k, "a", "a", nil)
	check(t, e1 != nil && e2 != nil, "the same id twice")
	b := must(RequestMeeting(k, "b", "a", strings.Repeat("x", 64), nil))
	_, e1 = b.Say([]byte("early"))
	_, e2 = b.Finish(nil)
	check(t, e1 == errNotMet && e2 == errNotMet && !b.Alive() && !b.Ready(), "before the start: %v, %v", e1, e2)
	_, err := b.Step(nil)
	check(t, err != nil && Reason(err) == "", "Step before Start: %v", err)
	must(b.Start())
	b.End()
	gone(t, b, "End during the handshake")
}

// Many goroutines use a meeting or a channel while it ends. Every message made is a real one: no key is cleared in use.
func TestMeetingEndWhileInUse(t *testing.T) {
	b, a := meet(t, NewKey(), "b", "a", "x", "", nil)
	var wg group
	for i := range 20 {
		wg.Go(func() {
			for range 50 {
				f, err := b.Say([]byte("x"))
				if err != nil {
					rejected(t, err, "the planets are gone", "Say")
					continue
				}
				if d, err := a.Hear(f); err != nil {
					rejected(t, err, "the planets are gone", "Hear")
				} else {
					check(t, string(d) == "x", "heard %q", d)
				}
			}
			if i == 0 {
				a.End()
				b.End()
			}
		})
	}
	wg.Wait()
	gone(t, a, "End")

	cb, ca := pair(t, NewKey(), SuiteX25519)
	for i := range 20 {
		wg.Go(func() {
			for range 50 {
				if f, err := cb.Seal([]byte("x")); err == nil {
					_, err = ca.Open(f)
					check(t, err == nil, "frame made during Close: %v", err)
				}
			}
			if i == 0 {
				cb.Close()
				cb.Close()
			}
		})
	}
	wg.Wait()
}
