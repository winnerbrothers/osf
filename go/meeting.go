// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

package osf

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

// Frame types of a meeting (spec section 10).
const (
	frameData  = 0
	frameAct   = 1
	frameFinal = 2
)

const maxAct = 64 // bytes

var (
	errGone   = &Rejected{"the planets are gone"}
	errNotMet = errors.New("osf: the planets have not met yet")
)

// Meeting is one act between two devices, such as a login, a transfer or a conversation. Each side makes a planet token
// for it. The device that asks calls [Meeting.Start]; then every received message goes into [Meeting.Step] and its result
// to the other side, until Step returns nil. After that both sides use [Meeting.Say] and [Meeting.Hear].
//
// A meeting ends with [Meeting.Finish] on either side, with [Meeting.End], when the handshake fails, when the act is not
// allowed, after Idle without a valid message from the other side, or after Active. Both planet tokens and the channel keys
// are then forgotten, and every call that needs them returns a [Rejected] error with reason "the planets are gone". Once the
// handshake is complete, a message that is forged, damaged, replayed or stale is refused and does not end the meeting.
//
// The time limits are checked during calls, not by a timer: a program that waits should call [Meeting.Alive] now and then.
//
// Set the fields before the first call. The methods are safe for concurrent use.
type Meeting struct {
	Suite  string        // default SuiteHybrid
	Delta  time.Duration // oldest message accepted after the handshake, default 2 seconds
	Active time.Duration // longest life of the meeting, default 1 hour
	MaxRTT time.Duration // refuse a longer round trip in the handshake; 0: no limit
	Idle   time.Duration // end after this time without a valid message from the other side, default 1 minute; 0: no limit

	mu      sync.Mutex
	link    *Link    // nil after the end
	ch      *Channel // nil before the handshake is complete and after the end
	allowed []string // accepting side
	act     string
	data    []byte
	ready   bool
	planets [2]string
	heard   time.Time // last valid message from the other side

	user, enrolled string // set by LoginServer.Meet: the user and the stored key the meeting was made with
}

// RequestMeeting is for the device that asks for the act. An act has a name of 1 to 64 bytes; data may be nil.
func RequestMeeting(key *Key, me, peer, act string, data []byte) (*Meeting, error) {
	if act == "" || len(act) > maxAct || !utf8.ValidString(act) {
		return nil, errors.New("osf: an act has a name of 1 to 64 bytes in UTF-8")
	}
	l, err := ConnectLink(key, me, peer)
	if err != nil {
		return nil, err
	}
	return newMeeting(l, act, data, nil), nil
}

// AcceptMeeting is for the device that waits. A request for an act that is not in allowed ends the meeting.
func AcceptMeeting(key *Key, me, peer string, allowed []string) (*Meeting, error) {
	l, err := AcceptLink(key, me, peer)
	if err != nil {
		return nil, err
	}
	return newMeeting(l, "", nil, allowed), nil
}

func newMeeting(l *Link, act string, data []byte, allowed []string) *Meeting {
	return &Meeting{Suite: l.Suite, Delta: l.Delta, Active: l.Active, MaxRTT: l.MaxRTT, Idle: time.Minute,
		link: l, act: act, data: bytes.Clone(data), allowed: slices.Clone(allowed)}
}

// handshake returns the link with the options of the meeting. The caller holds the lock, here and below.
func (m *Meeting) handshake() *Link {
	l := m.link
	l.Suite, l.Delta, l.Active, l.MaxRTT = m.Suite, m.Delta, m.Active, m.MaxRTT
	return l
}

// Start returns the first message.
func (m *Meeting) Start() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alive(); m.link == nil {
		return nil, errGone
	}
	return m.handshake().Hello()
}

// Step takes a message from the other side and returns the next message to send, or nil when there is none.
// Then [Meeting.Ready] is true.
func (m *Meeting) Step(msg []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.alive(); m.link == nil {
		return nil, errGone
	}
	if m.ready {
		return nil, errors.New("osf: the planets have met: use Say and Hear")
	}
	if m.ch != nil {
		return nil, m.accept(msg)
	}
	l := m.handshake()
	out, err := l.Step(msg)
	if err != nil {
		if l.dead {
			m.end()
		}
		return nil, err
	}
	if m.ch = l.Channel(); m.ch == nil {
		return out, nil
	}
	m.heard = time.Now()
	m.planets = [2]string{m.ch.tx().tok.addr, m.ch.rx().tok.addr}
	if !l.connecting {
		return out, nil
	}
	slices.Reverse(m.planets[:])
	out, err = m.seal(frameAct, slices.Concat([]byte{byte(len(m.act))}, []byte(m.act), m.data))
	m.ready = err == nil
	return out, err
}

// accept reads message 7, the request.
func (m *Meeting) accept(msg []byte) error {
	typ, d, err := m.open(msg)
	if err != nil {
		return err
	}
	if typ != frameAct || len(d) == 0 || d[0] == 0 || d[0] > maxAct || len(d) < 1+int(d[0]) || !utf8.Valid(d[1:1+d[0]]) {
		m.end()
		return errMalformed
	}
	act := string(d[1 : 1+d[0]])
	if !slices.Contains(m.allowed, act) {
		m.end()
		return &Rejected{"act not allowed"}
	}
	m.act, m.data, m.ready = act, d[1+d[0]:], true
	return nil
}

// seal and open report a meeting whose time ran out during the call like one that ended before.
func (m *Meeting) seal(typ byte, data []byte) ([]byte, error) {
	out, err := m.ch.SealTyped(typ, data)
	if err != nil && !m.alive() {
		err = errGone
	}
	return out, err
}

func (m *Meeting) open(msg []byte) (byte, []byte, error) {
	typ, data, err := m.ch.OpenTyped(msg)
	if err == nil {
		m.heard = time.Now()
	} else if !m.alive() {
		err = errGone
	}
	return typ, data, err
}

// met returns nil if both sides are ready and the meeting has not ended.
func (m *Meeting) met() error {
	if m.alive(); m.link == nil {
		return errGone
	}
	if !m.ready {
		return errNotMet
	}
	return nil
}

// Say encrypts data into one message for the other side.
func (m *Meeting) Say(data []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.met(); err != nil {
		return nil, err
	}
	return m.seal(frameData, data)
}

// Hear returns the data of a message, or a [Rejected] error. After the last message, made by Finish on the other side,
// the planets are gone and Alive is false.
func (m *Meeting) Hear(msg []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.met(); err != nil {
		return nil, err
	}
	typ, data, err := m.open(msg)
	if err != nil {
		return nil, err
	}
	switch typ {
	case frameData:
	case frameFinal:
		m.end()
	default:
		return nil, errMalformed
	}
	return data, nil
}

// Finish returns the last message of the act; data may be nil. The planets of this side are gone at once, those of the
// other side when the message arrives.
func (m *Meeting) Finish(data []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.met(); err != nil {
		return nil, err
	}
	out, err := m.seal(frameFinal, data)
	if err != nil {
		return nil, err
	}
	m.end()
	return out, nil
}

// End forgets both planet tokens and all keys of the meeting. The other side is not told. See [Channel.Close].
func (m *Meeting) End() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.end()
}

func (m *Meeting) end() {
	if m.ch != nil {
		m.ch.Close()
	}
	m.link, m.ch = nil, nil
}

// Alive reports whether the handshake is complete and the meeting has not ended. It ends a meeting whose time is over.
func (m *Meeting) Alive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.alive()
}

func (m *Meeting) alive() bool {
	if m.ch != nil && (m.ch.now() >= m.ch.expires || m.Idle != 0 && time.Since(m.heard) > m.Idle) {
		m.end()
	}
	return m.ch != nil
}

// Ready reports whether the planets have met: the request was sent or, on the accepting side, received and allowed.
// It stays true after the end.
func (m *Meeting) Ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ready
}

// Act is the name of the act. On the accepting side it is empty until Ready.
func (m *Meeting) Act() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.act
}

// Data is the data of the request. On the accepting side it is empty until Ready.
func (m *Meeting) Data() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.data)
}

// Planets returns the addresses of the two planet tokens, that of the accepting side first. They are the same on both
// sides, are empty until the handshake is complete and stay readable after the end.
func (m *Meeting) Planets() [2]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.planets
}
