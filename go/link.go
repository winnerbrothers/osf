// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

package osf

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Suites for [Link]. Both devices must use the same one; a different one is refused, so it cannot be downgraded.
const (
	SuiteX25519 = "X25519"         // for peers in PHP, JavaScript, Java, .NET, Rust and C
	SuiteHybrid = "X25519MLKEM768" // X25519 and ML-KEM-768, for peers in Go and Python
)

// ---------------------------------------------------------------------------
// Planet token: made for one connection
// ---------------------------------------------------------------------------

type planetToken struct {
	addr string
	t1   int64
	planet
}

func tokenAddr(t1 int64, p planet) string {
	return shaHex("OSF|addr|" + dec(t1) + "|" + h16(p.lon, p.lat, p.az))
}

type vec [3]float64

func dot(a, b vec) float64 { return a[0]*b[0] + a[1]*b[1] + a[2]*b[2] }
func cross(a, b vec) vec {
	return vec{a[1]*b[2] - a[2]*b[1], a[2]*b[0] - a[0]*b[2], a[0]*b[1] - a[1]*b[0]}
}

// newToken gives the stored planet a fresh random axis and expresses its point relative to that axis.
// Floating point is fine here: only the creator computes this and then sends the integers.
func newToken(key *Key, dev string, t1 int64) *planetToken {
	const turn = 2 * math.Pi
	p, r := key.planet(dev), random(40)
	u := func(i int) uint64 { return binary.BigEndian.Uint64(r[i:]) }
	part := func(x uint64) float64 { return float64(x) / (1 << 64) }
	asin := func(x float64) float64 { return math.Asin(max(-1, min(1, x))) }
	phase := func(rad float64) uint64 {
		f := rad / turn
		return uint64((f-math.Floor(f))*(1<<53)) << 11
	}
	lat, lon := asin(part(p.lat)*2-1), part(p.lon)*turn
	pt := vec{math.Cos(lat) * math.Cos(lon), math.Cos(lat) * math.Sin(lon), math.Sin(lat)}
	z, a := part(u(0))*2-1, part(u(8))*turn
	s := math.Sqrt(max(0, 1-z*z))
	axis, ref := vec{s * math.Cos(a), s * math.Sin(a), z}, vec{0, 0, 1}
	if math.Abs(z) >= 0.9 {
		ref = vec{1, 0, 0}
	}
	e1 := cross(axis, ref)
	n := math.Sqrt(dot(e1, e1))
	e1 = vec{e1[0] / n, e1[1] / n, e1[2] / n}
	e2 := cross(axis, e1)
	q := planet{
		lon: phase(math.Atan2(dot(pt, e2), dot(pt, e1))),
		lat: phase(asin(dot(pt, axis))),
		az:  phase(math.Atan2(e1[2], e2[2])) + u(32),
		wh:  u(16) | 1,
		wv:  u(24) | 1,
	}
	return &planetToken{tokenAddr(t1, q), t1, q}
}

func (k *planetToken) predict(t int64) string {
	return shaHex("OSF|pred|" + k.addr + "|" + dec(t) + "|" + h16(k.at(t-k.t1)))
}

func (k *planetToken) info() string {
	return k.addr + "|" + dec(k.t1) + "|" + h16(k.lon, k.lat, k.az, k.wh, k.wv)
}

func parseToken(s string) (*planetToken, error) {
	f := strings.Split(s, "|")
	if len(f) != 7 {
		return nil, errMalformed
	}
	t1, err := parseT(f[1])
	if err != nil {
		return nil, err
	}
	var v [5]uint64
	for i := range v {
		b, err := unhex(f[i+2])
		if err != nil || len(b) != 8 {
			return nil, errMalformed
		}
		v[i] = binary.BigEndian.Uint64(b)
	}
	p := planet{v[0], v[1], v[2], v[3], v[4]}
	if !ctEqual(f[0], tokenAddr(t1, p)) {
		return nil, &Rejected{"token address mismatch"}
	}
	return &planetToken{f[0], t1, p}, nil
}

// ---------------------------------------------------------------------------
// Channel
// ---------------------------------------------------------------------------

const (
	window    = 1024
	maxFrames = 1 << 32
	headLen   = 18
)

// direction is the key and the planet token of one sender.
type direction struct {
	key []byte
	tok *planetToken
}

func (d *direction) keyAt(head []byte, t int64) []byte {
	lon, lat, az := d.tok.at(t - d.tok.t1)
	b := binary.BigEndian.AppendUint64(append([]byte(nil), head...), lon)
	b = binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(b, lat), az)
	return mac(d.key, string(b))
}

func frameIV(seq uint64) []byte { return binary.BigEndian.AppendUint64(make([]byte, 4, 12), seq) }

func (d *direction) frame(typ byte, seq uint64, t int64, data []byte) []byte {
	head := binary.BigEndian.AppendUint64([]byte{1, typ}, seq)
	head = binary.BigEndian.AppendUint64(head, uint64(t))
	return gcm(d.keyAt(head, t)).Seal(head, frameIV(seq), data, head)
}

// Channel is an established link. Losing or reordering frames is harmless. It is safe for concurrent use.
type Channel struct {
	delta, expires int64 // ms
	session        string
	base           int64
	start          time.Time // link time runs on the monotonic clock

	use    sync.RWMutex // held for reading while a key is in use, so that Close cannot clear it halfway
	mu     sync.Mutex
	tx, rx func() *direction // nil after Close
	seq    uint64            // next number to send
	next   uint64            // highest number received + 1
	seen   [window]uint64
}

// Session is an identifier that is the same on both sides. It is not secret.
func (c *Channel) Session() string { return c.session }

// Expires is the link time after which the channel refuses to work.
func (c *Channel) Expires() time.Time { return time.UnixMilli(c.expires) }

// Time is the link time: the clock of the accepting side, as known here.
func (c *Channel) Time() time.Time { return time.UnixMilli(c.now()) }

func (c *Channel) now() int64 { return c.base + time.Since(c.start).Milliseconds() }

// Seal encrypts data into one frame. The only error is ErrChannelExpired.
func (c *Channel) Seal(data []byte) ([]byte, error) { return c.SealTyped(0, data) }

// SealTyped is [Channel.Seal] with a type of your choice, which is authenticated but not secret.
func (c *Channel) SealTyped(typ byte, data []byte) ([]byte, error) {
	c.use.RLock()
	defer c.use.RUnlock()
	c.mu.Lock()
	t, seq, d := c.now(), c.seq, c.tx
	if d == nil || t >= c.expires || seq >= maxFrames {
		c.mu.Unlock()
		return nil, ErrChannelExpired
	}
	c.seq++
	c.mu.Unlock()
	return d().frame(typ, seq, t, data), nil
}

// Open returns the data of a frame, or a [Rejected] error with reason malformed, expired, stale, replay or forged.
func (c *Channel) Open(frame []byte) ([]byte, error) {
	_, data, err := c.OpenTyped(frame)
	return data, err
}

// used reports whether seq was received or is too old to tell. The caller holds the lock.
func (c *Channel) used(seq uint64) bool {
	return seq >= maxFrames || seq+window < c.next || c.seen[seq%window] == seq+1
}

// OpenTyped is [Channel.Open] and also returns the frame's type.
func (c *Channel) OpenTyped(frame []byte) (typ byte, data []byte, err error) {
	if len(frame) < headLen+16 || frame[0] != 1 {
		return 0, nil, errMalformed
	}
	c.use.RLock()
	defer c.use.RUnlock()
	head := append([]byte(nil), frame[:headLen]...)
	seq, ut := binary.BigEndian.Uint64(head[2:]), binary.BigEndian.Uint64(head[10:])
	c.mu.Lock()
	now, d, used := c.now(), c.rx, c.used(seq)
	c.mu.Unlock()
	if d == nil || now >= c.expires {
		return 0, nil, &Rejected{"expired"}
	}
	t := int64(min(ut, maxT+1))
	if t > maxT || now-t > c.delta || t-now > c.delta {
		return 0, nil, &Rejected{"stale"}
	}
	if used {
		return 0, nil, &Rejected{"replay"}
	}
	data, err = unseal(d().keyAt(head, t), frameIV(seq), frame[headLen:], head, "forged")
	if err != nil {
		return 0, nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used(seq) { // the same frame may have been opened in another goroutine meanwhile
		return 0, nil, &Rejected{"replay"}
	}
	c.seen[seq%window] = seq + 1
	c.next = max(c.next, seq+1)
	return head[1], data, nil
}

// Close forgets the keys and both planet tokens. It clears them first, but Go cannot guarantee that no copy is left in memory.
func (c *Channel) Close() {
	c.use.Lock()
	defer c.use.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range []func() *direction{c.tx, c.rx} {
		if f != nil {
			d := f()
			clear(d.key)
			*d.tok = planetToken{}
			d.key, d.tok = nil, nil
		}
	}
	c.tx, c.rx = nil, nil
}

// ---------------------------------------------------------------------------
// Handshake (spec section 9)
// ---------------------------------------------------------------------------

// Link makes a [Channel] between two devices with six messages. The device that asks calls [Link.Hello]; then every
// received message goes into [Link.Step] and its result to the other side, until Step returns nil. If a message is
// lost, start again with a new Link. Set the fields before the first call. Use a Link from one goroutine.
type Link struct {
	Suite  string        // default SuiteHybrid
	Delta  time.Duration // oldest frame accepted, default 2 seconds
	Active time.Duration // life of the channel, default 1 hour
	MaxRTT time.Duration // refuse a longer round trip, which limits how far away a relay can be; 0: no limit

	key        *Key
	me, peer   string
	connecting bool

	mu   sync.Mutex
	n    int // messages seen by this side
	dead bool
	rtt  time.Duration // -1: not measured
	s    func() *handshake
	ch   *Channel
}

type handshake struct {
	x              *ecdh.PrivateKey
	kem            *mlkem.DecapsulationKey768
	m1             string
	start, sent    time.Time
	ta             int64
	peerT          int64     // link time ...
	peerM          time.Time // ... at this moment of our monotonic clock
	th, prk        []byte
	hsA, hsB       []byte
	tokenA, tokenB *planetToken
}

// ConnectLink is for the device that asks for the connection. me and peer are the names of the two devices.
func ConnectLink(key *Key, me, peer string) (*Link, error) { return newLink(key, me, peer, true) }

// AcceptLink is for the device that waits for the connection.
func AcceptLink(key *Key, me, peer string) (*Link, error) { return newLink(key, me, peer, false) }

func validID(id string) bool {
	return id != "" && utf8.ValidString(id) && utf8.RuneCountInString(id) <= 128 && !strings.ContainsAny(id, "|\n")
}

func newLink(key *Key, me, peer string, connecting bool) (*Link, error) {
	for _, id := range []string{me, peer} {
		if !validID(id) {
			return nil, errors.New("osf: bad device id")
		}
	}
	if me == peer {
		return nil, errors.New("osf: the two device ids must differ")
	}
	return &Link{Suite: SuiteHybrid, Delta: 2 * time.Second, Active: time.Hour,
		key: key, me: me, peer: peer, connecting: connecting, rtt: -1, s: hide(&handshake{})}, nil
}

// Channel returns nil until the handshake is complete.
func (l *Link) Channel() *Channel {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ch
}

// RTT is the shortest round trip measured during the handshake, or -1 before the first measurement.
func (l *Link) RTT() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rtt
}

func (l *Link) checkSuite() error {
	if l.Suite != SuiteX25519 && l.Suite != SuiteHybrid {
		return errors.New("osf: unknown suite")
	}
	return nil
}

// Hello returns the first message.
func (l *Link) Hello() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.connecting || l.n != 0 {
		return nil, errors.New("osf: Hello is the first call on the connecting side")
	}
	if err := l.checkSuite(); err != nil {
		return nil, err
	}
	s := l.s()
	var err error
	if s.x, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	pub := s.x.PublicKey().Bytes()
	if l.Suite == SuiteHybrid {
		if s.kem, err = mlkem.GenerateKey768(); err != nil {
			return nil, err
		}
		pub = append(pub, s.kem.EncapsulationKey().Bytes()...)
	}
	nb, tb := hex.EncodeToString(random(32)), nowMs()
	s.m1 = strings.Join([]string{"1", l.Suite, l.peer, l.me, nb, dec(tb), hex.EncodeToString(pub)}, "|")
	g, err := Tag(l.key, tb, nb, "link1", shaHex(s.m1))
	if err != nil {
		return nil, err
	}
	l.n = 1
	s.start = time.Now()
	s.sent = s.start
	return json.Marshal(map[string]string{"m": s.m1, "tag": g})
}

// Step takes a message from the other side and returns the next message to send, or nil when there is none.
// After a [Rejected] error the Link cannot be used any more.
func (l *Link) Step(msg []byte) ([]byte, error) {
	arrived := time.Now()
	if !l.mu.TryLock() {
		return nil, errors.New("osf: Step is still running")
	}
	defer l.mu.Unlock()
	if l.dead {
		return nil, &Rejected{"handshake already failed"}
	}
	if err := l.checkSuite(); err != nil {
		return nil, err
	}
	on := map[int]func([]byte, time.Time) ([]byte, error){0: l.on1, 2: l.on3, 4: l.on5}
	if l.connecting {
		on = map[int]func([]byte, time.Time) ([]byte, error){1: l.on2, 3: l.on4, 5: l.on6}
	}
	f := on[l.n]
	if f == nil {
		return nil, errors.New("osf: unexpected message")
	}
	var out []byte
	var err error
	if l.n > 0 && arrived.Sub(l.s().start) > 30*time.Second {
		err = &Rejected{"handshake took too long"}
	} else {
		out, err = f(msg, arrived)
	}
	if err != nil {
		l.dead, l.s = true, nil
		return nil, err
	}
	l.n += 2
	if l.ch != nil {
		l.s = nil // forget the handshake keys
	}
	return out, nil
}

var errHandshake = &Rejected{"handshake failed"}

// fields parses {"m": "1|...", second: "..."} and splits m into n fields.
func fields(msg []byte, second string, n int) (m, other string, f []string, err error) {
	var d map[string]any
	if !utf8.Valid(msg) || json.Unmarshal(msg, &d) != nil {
		return "", "", nil, errHandshake
	}
	m, _ = d["m"].(string)
	other, ok := d[second].(string)
	f = strings.Split(m, "|")
	if !ok || len(f) != n || f[0] != "1" {
		return "", "", nil, errMalformed
	}
	return m, other, f, nil
}

// peerKey splits the peer's public value into the X25519 key and the ML-KEM part of the given size.
func (l *Link) peerKey(s string, kemSize int) (*ecdh.PublicKey, []byte, error) {
	b, err := unhex(s)
	if l.Suite != SuiteHybrid {
		kemSize = 0
	}
	if err != nil || len(b) != 32+kemSize {
		return nil, nil, errMalformed
	}
	pub, err := ecdh.X25519().NewPublicKey(b[:32])
	if err != nil {
		return nil, nil, errMalformed
	}
	return pub, b[32:], nil
}

func (l *Link) on1(msg []byte, _ time.Time) ([]byte, error) {
	m1, g, f, err := fields(msg, "tag", 7)
	if err != nil {
		return nil, err
	}
	tb, err := parseT(f[5])
	if err != nil {
		return nil, err
	}
	if !VerifyTag(l.key, tb, f[4], g, "link1", shaHex(m1)) {
		return nil, &Rejected{"request not authentic"}
	}
	if f[1] != l.Suite || f[2] != l.me || f[3] != l.peer {
		return nil, &Rejected{"wrong suite or identity"}
	}
	peer, ek, err := l.peerKey(f[6], mlkem.EncapsulationKeySize768)
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ikm, err := x.ECDH(peer) // refuses an all-zero result
	if err != nil {
		return nil, errMalformed
	}
	pub := x.PublicKey().Bytes()
	if l.Suite == SuiteHybrid {
		k, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return nil, errMalformed
		}
		ss, ct := k.Encapsulate()
		ikm, pub = append(ikm, ss...), append(pub, ct...)
	}
	// The wall clock is read once; a later clock correction cannot disturb the link.
	s, now := l.s(), time.Now()
	s.ta, s.start, s.sent = now.UnixMilli(), now, now
	s.peerT, s.peerM = s.ta, now
	m2 := "1|" + hex.EncodeToString(random(32)) + "|" + dec(s.ta) + "|" + hex.EncodeToString(pub)
	l.keys(m1, m2, ikm)
	s.tokenA = newToken(l.key, l.me, s.ta) // claim 9 (a)
	return json.Marshal(map[string]string{"m": m2, "box": string(s.seal(s.hsA, 2, s.tokenA.info()))})
}

func (l *Link) on2(msg []byte, arrived time.Time) ([]byte, error) {
	s := l.s()
	m2, box, f, err := fields(msg, "box", 4)
	if err != nil {
		return nil, err
	}
	peer, ct, err := l.peerKey(f[3], mlkem.CiphertextSize768)
	if err != nil {
		return nil, err
	}
	ikm, err := s.x.ECDH(peer)
	if err != nil {
		return nil, errMalformed
	}
	if l.Suite == SuiteHybrid {
		ss, err := s.kem.Decapsulate(ct)
		if err != nil {
			return nil, errMalformed
		}
		ikm = append(ikm, ss...)
	}
	s.x, s.kem = nil, nil
	l.keys(s.m1, m2, ikm)
	info, err := s.open(s.hsA, 2, []byte(box))
	if err != nil {
		return nil, err
	}
	if s.tokenA, err = parseToken(info); err != nil {
		return nil, err
	}
	if dec(s.tokenA.t1) != f[2] {
		return nil, errMalformed
	}
	l.sample(arrived, &s.tokenA.t1)
	t2 := s.tokenA.t1 + time.Since(arrived).Milliseconds()    // never ahead of the peer's clock
	out := s.seal(s.hsB, 3, dec(t2)+"|"+s.tokenA.predict(t2)) // claim 9 (b)
	s.sent = time.Now()
	return out, nil
}

func (l *Link) on3(msg []byte, arrived time.Time) ([]byte, error) {
	s := l.s()
	if err := s.check(s.hsB, 3, msg, s.tokenA, float64(s.ta)+ms(arrived.Sub(s.sent))+50); err != nil {
		return nil, err
	}
	l.sample(arrived, nil)
	s.sent = time.Now()
	return s.seal(s.hsA, 4, "connect|"+dec(s.linkTime())), nil
}

func (l *Link) on4(msg []byte, arrived time.Time) ([]byte, error) {
	s := l.s()
	text, err := s.open(s.hsA, 4, msg)
	if err != nil {
		return nil, err
	}
	stamp, ok := strings.CutPrefix(text, "connect|")
	t, err := parseT(stamp)
	if !ok || err != nil {
		return nil, errMalformed
	}
	l.sample(arrived, &t)
	if err := l.relayCheck(); err != nil {
		return nil, err
	}
	s.tokenB = newToken(l.key, l.me, s.linkTime()) // claim 9 (c)
	return s.seal(s.hsB, 5, s.tokenB.info()), nil
}

func (l *Link) on5(msg []byte, arrived time.Time) ([]byte, error) {
	s := l.s()
	info, err := s.open(s.hsB, 5, msg)
	if err != nil {
		return nil, err
	}
	if s.tokenB, err = parseToken(info); err != nil {
		return nil, err
	}
	l.sample(arrived, nil)
	if err := l.relayCheck(); err != nil {
		return nil, err
	}
	t2 := max(s.tokenB.t1, s.linkTime())
	out := s.seal(s.hsA, 6, dec(t2)+"|"+s.tokenB.predict(t2))
	l.finish()
	return out, nil
}

func (l *Link) on6(msg []byte, _ time.Time) ([]byte, error) {
	s := l.s()
	if err := s.check(s.hsA, 6, msg, s.tokenB, float64(s.linkTime())+ms(l.rtt)+50); err != nil {
		return nil, err
	}
	l.finish()
	return nil, nil
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func (s *handshake) check(key []byte, n byte, msg []byte, tok *planetToken, latest float64) error {
	text, err := s.open(key, n, msg)
	if err != nil {
		return err
	}
	stamp, hash, _ := strings.Cut(text, "|")
	t, err := parseT(stamp)
	if err != nil {
		return err
	}
	if t < tok.t1 || float64(t) > latest || !ctEqual(tok.predict(t), hash) {
		return &Rejected{"prediction does not match"}
	}
	return nil
}

func (s *handshake) linkTime() int64 { return s.peerT + time.Since(s.peerM).Milliseconds() }

// sample keeps the shorter of two round trips: its midpoint estimate is wrong by at most half of it.
func (l *Link) sample(arrived time.Time, peerT *int64) {
	rtt := arrived.Sub(l.s().sent)
	if l.rtt >= 0 && rtt >= l.rtt {
		return
	}
	l.rtt = rtt
	if peerT != nil {
		l.s().peerT, l.s().peerM = *peerT, l.s().sent.Add(rtt/2)
	}
}

func (l *Link) relayCheck() error {
	if l.MaxRTT != 0 && l.rtt > l.MaxRTT {
		return &Rejected{"round trip too long (possible relay)"}
	}
	return nil
}

func (l *Link) keys(m1, m2 string, ikm []byte) {
	s := l.s()
	s.th = sha(m1, "\n", m2)
	s.prk = mac(l.key.mac("OSF|link|", hex.EncodeToString(s.th)), string(ikm))
	s.hsA, s.hsB = s.expand("osf hs a>b", s.th), s.expand("osf hs b>a", s.th)
}

// expand is HKDF-Expand with a 32-byte result.
func (s *handshake) expand(label string, th []byte) []byte {
	return mac(s.prk, label, string(th), "\x01")
}

func boxIV(n byte) []byte { return append(make([]byte, 11), n) }

func (s *handshake) seal(key []byte, n byte, text string) []byte {
	return []byte(hex.EncodeToString(gcm(key).Seal(nil, boxIV(n), []byte(text), s.th)))
}

func (s *handshake) open(key []byte, n byte, msg []byte) (string, error) {
	b, err := unhex(string(msg))
	if err != nil {
		return "", err
	}
	p, err := unseal(key, boxIV(n), b, s.th, "handshake failed")
	return string(p), err
}

func (l *Link) finish() {
	s := l.s()
	th := sha(string(s.th), string(sha(s.tokenA.info())), string(sha(s.tokenB.info())))
	a := &direction{s.expand("osf ch a>b", th), s.tokenA}
	b := &direction{s.expand("osf ch b>a", th), s.tokenB}
	if l.connecting {
		a, b = b, a
	}
	l.ch = &Channel{tx: hide(a), rx: hide(b), delta: l.Delta.Milliseconds(), base: s.linkTime(), start: time.Now(),
		expires: min(s.tokenA.t1, s.tokenB.t1) + l.Active.Milliseconds(), session: hex.EncodeToString(th)[:16]}
}
