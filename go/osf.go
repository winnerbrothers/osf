// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

// Package osf implements OSF (Orbital State Function): encryption, signed data, passwordless
// login and secure device links. It uses only the Go standard library.
//
//	key := osf.NewKey()                                // key.Text() is the secret to store
//	box := osf.Encrypt(key, []byte("hello"))           // osf.Decrypt(key, box) returns "hello"
//	tok := osf.Sign(key, []byte("pay 100"))            // osf.Verify(key, []byte("pay 100"), tok) == true
//
// Refused data gives a *[Rejected] error with a reason. Package functions, [Key], [MemoryStore],
// [LoginServer], [TxVerifier], [Channel] and [Meeting] are safe for concurrent use; [LoginClient] and [Link]
// each serve one login or handshake at a time. Functions panic if given a nil or zero Key.
//
// Specification: spec/OSF.md in the repository.
package osf

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const maxT = 1<<53 - 1 // times are integers that JavaScript can represent exactly

// Rejected reports data that failed authentication, was altered, expired or replayed.
type Rejected struct{ Reason string }

func (e *Rejected) Error() string { return "osf: " + e.Reason }

// Reason returns the reason if err is a [Rejected] error, otherwise "".
func Reason(err error) string {
	var r *Rejected
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

var (
	ErrInvalidKey         = errors.New("osf: not an osfk_ key")
	ErrAlreadyEnrolled    = errors.New("osf: user is already enrolled")
	ErrServerNotAuthentic = errors.New("osf: server is not authentic") // do not continue the login
	ErrChannelExpired     = errors.New("osf: channel expired: make a new link")

	errMalformed = &Rejected{"malformed"}
)

// ---------------------------------------------------------------------------
// Encodings and primitives
// ---------------------------------------------------------------------------

func nowMs() int64 { return time.Now().UnixMilli() }

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails since Go 1.24
	return b
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// unb64u and unhex accept exactly one encoding per value.
func unb64u(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || b64u(b) != s {
		return nil, errMalformed
	}
	return b, nil
}

func unhex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(b) != s {
		return nil, errMalformed
	}
	return b, nil
}

func parseT(s string) (int64, error) {
	t, err := strconv.ParseInt(s, 10, 64)
	if err != nil || t < 0 || t > maxT || dec(t) != s {
		return 0, errMalformed
	}
	return t, nil
}

func dec(t int64) string { return strconv.FormatInt(t, 10) }

func h16(v ...uint64) string {
	var sb strings.Builder
	for i, x := range v {
		if i > 0 {
			sb.WriteByte('|')
		}
		fmt.Fprintf(&sb, "%016x", x)
	}
	return sb.String()
}

func sha(parts ...string) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
	}
	return h.Sum(nil)
}

func shaHex(s string) string { return hex.EncodeToString(sha(s)) }

func mac(key []byte, parts ...string) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write([]byte(p))
	}
	return h.Sum(nil)
}

func ctEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func gcm(key []byte) cipher.AEAD {
	c, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // keys are always 32 bytes
	}
	g, err := cipher.NewGCM(c)
	if err != nil {
		panic(err)
	}
	return g
}

func unseal(key, iv, ct, aad []byte, why string) ([]byte, error) {
	p, err := gcm(key).Open(nil, iv, ct, aad)
	if err != nil {
		return nil, &Rejected{why}
	}
	return p, nil
}

// matches reports whether s has at most max characters, all of them a-z, 0-9, _ or - (or A-Z if upper).
func matches(s string, max int, upper bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || upper && c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return len(s) <= max
}

// ---------------------------------------------------------------------------
// Keys (spec sections 2 and 3)
// ---------------------------------------------------------------------------

// Key is a shared secret key. Printing it shows only its fingerprint.
type Key struct {
	t0 int64
	s  func() *secret
}

// hide keeps v in a function: package fmt can show the content of private fields and pointers, but not of functions.
func hide[T any](v T) func() T { return func() T { return v } }

type secret struct {
	seed   []byte
	planet planet
}

type planet struct{ lon, lat, az, wh, wv uint64 }

// at returns the state after dt milliseconds.
func (p planet) at(dt int64) (lon, lat, az uint64) {
	return p.lon + p.wh*uint64(dt), p.lat + p.wv*uint64(dt), p.az
}

// NewKey creates a key. Save key.Text() and read it back with [ParseKey].
func NewKey() *Key { return newKey(nowMs(), random(32)) }

// ParseKey reads the text form "osfk_...".
func ParseKey(text string) (*Key, error) {
	body, ok := strings.CutPrefix(text, "osfk_")
	raw, err := unb64u(body)
	if !ok || err != nil || len(raw) != 40 || binary.BigEndian.Uint64(raw) > maxT {
		return nil, ErrInvalidKey
	}
	return newKey(int64(binary.BigEndian.Uint64(raw)), raw[8:]), nil
}

func newKey(t0 int64, seed []byte) *Key {
	s := &secret{seed: seed}
	k := &Key{t0, hide(s)}
	s.planet = k.planet("")
	return k
}

// Text returns the secret itself. Whoever has it has your access: store it like a password.
func (k *Key) Text() string {
	return "osfk_" + b64u(append(binary.BigEndian.AppendUint64(nil, uint64(k.t0)), k.s().seed...))
}

// Fingerprint identifies the key. It is safe to show or log.
func (k *Key) Fingerprint() string { return hex.EncodeToString(k.mac("OSF|fingerprint"))[:16] }

func (k Key) String() string {
	if k.s == nil {
		return "<osf.Key invalid>"
	}
	return "<osf.Key " + k.Fingerprint() + ">"
}

// GoString returns the same text as String.
func (k Key) GoString() string { return k.String() }

// Format prints the fingerprint for every verb, so that a key cannot reach a log by accident.
func (k Key) Format(f fmt.State, _ rune) { fmt.Fprint(f, k.String()) }

// MarshalText always fails: a key must be saved on purpose, with Text.
func (k Key) MarshalText() ([]byte, error) {
	return nil, errors.New("osf: a Key is not saved automatically; use Text")
}

func (k *Key) mac(parts ...string) []byte { return mac(k.s().seed, parts...) }

func (k *Key) planet(dev string) planet {
	u := binary.BigEndian.Uint64
	a := k.mac("OSF|planet|position|", dec(k.t0), "|", dev)
	r := k.mac("OSF|planet|rotation|", dec(k.t0), "|", dev)
	return planet{u(a), u(a[8:]), u(a[16:]), u(r) | 1, u(r[8:]) | 1}
}

func (k *Key) state(t int64) string {
	return "OSF|state|" + dec(t) + "|" + h16(k.s().planet.at(t-k.t0))
}

func (k *Key) stateKey(t int64) []byte { return k.mac(k.state(t)) }

// ---------------------------------------------------------------------------
// Tags and signed data (spec sections 4 and 5)
// ---------------------------------------------------------------------------

// Tag authenticates aad for one time t (Unix milliseconds), nonce and domain. Most programs want [Sign].
func Tag(key *Key, t int64, nonce, domain, aad string) (string, error) {
	if domain == "" || !matches(domain, 32, false) || !matches(nonce, 128, true) || t < 0 || t > maxT {
		return "", errors.New("osf: bad domain, nonce or time")
	}
	return hex.EncodeToString(mac(key.stateKey(t), "OSF|tag|", domain, "|", dec(t), "|", nonce, "|", aad)), nil
}

// VerifyTag checks a tag made by [Tag]. It does not check the age of t.
func VerifyTag(key *Key, t int64, nonce, candidate, domain, aad string) bool {
	want, err := Tag(key, t, nonce, domain, aad)
	return err == nil && ctEqual(want, candidate)
}

// Sign authenticates data and returns a short token to keep or send next to it.
// Both sides need the same key, so it proves nothing to third parties.
func Sign(key *Key, data []byte) string {
	s, _ := SignFor(key, data, "data") // "data" is a valid purpose
	return s
}

// SignFor is [Sign] for one purpose ([a-z0-9_-], 1 to 32 characters). A token for one purpose is refused for others.
func SignFor(key *Key, data []byte, purpose string) (string, error) {
	return signAt(key, string(data), purpose, nowMs())
}

func signAt(key *Key, data, purpose string, now int64) (string, error) {
	n := hex.EncodeToString(random(16))
	g, err := Tag(key, now, n, purpose, shaHex(data))
	if err != nil {
		return "", err
	}
	return "osfs." + dec(now) + "." + n + "." + g, nil
}

// Verify reports whether token was made with this key for exactly this data.
func Verify(key *Key, data []byte, token string) bool { return VerifyFor(key, data, token, "data", 0) }

// VerifyFor is [Verify] for one purpose. If maxAge is not 0, older tokens are refused.
func VerifyFor(key *Key, data []byte, token, purpose string, maxAge time.Duration) bool {
	return verifyAt(key, string(data), token, purpose, maxAge != 0, maxAge.Milliseconds(), nowMs())
}

func verifyAt(key *Key, data, token, purpose string, checkAge bool, maxAge, now int64) bool {
	p := strings.Split(token, ".")
	if len(p) != 4 || p[0] != "osfs" {
		return false
	}
	t, err := parseT(p[1])
	if err != nil || checkAge && (now-t < -1000 || now-t > maxAge) {
		return false
	}
	return VerifyTag(key, t, p[2], p[3], purpose, shaHex(data))
}

// ---------------------------------------------------------------------------
// Encryption and password-wrapped keys (spec sections 6 and 7)
// ---------------------------------------------------------------------------

// Encrypt returns ASCII text that is safe in a database column, JSON or a URL.
func Encrypt(key *Key, data []byte) string { return EncryptAAD(key, data, "") }

// Decrypt returns the original data, or a [Rejected] error if the key is wrong or anything was altered.
func Decrypt(key *Key, box string) ([]byte, error) { return DecryptAAD(key, box, "") }

// EncryptAAD also binds the box to aad, for example a row number. Decryption needs the same aad; it is not stored.
func EncryptAAD(key *Key, data []byte, aad string) string {
	t, salt, iv := nowMs(), random(16), random(12)
	head := "osfe." + dec(t) + "." + b64u(salt)
	ek := mac(key.stateKey(t), "OSF|enc|", hex.EncodeToString(salt))
	return head + "." + b64u(gcm(ek).Seal(iv, iv, data, []byte(head+"|"+aad)))
}

// DecryptAAD opens a box made by [EncryptAAD].
func DecryptAAD(key *Key, box, aad string) ([]byte, error) {
	head, salt, raw, err := splitBox(box, "osfe")
	if err != nil {
		return nil, err
	}
	t, err := parseT(strings.Split(head, ".")[1])
	if err != nil {
		return nil, err
	}
	ek := mac(key.stateKey(t), "OSF|enc|", hex.EncodeToString(salt))
	return unseal(ek, raw[:12], raw[12:], []byte(head+"|"+aad), "wrong key or altered data")
}

// splitBox parses "prefix.x.salt.body"; head is everything before the last dot.
func splitBox(s, prefix string) (head string, salt, raw []byte, err error) {
	p := strings.Split(s, ".")
	if len(p) != 4 || p[0] != prefix {
		return "", nil, nil, errMalformed
	}
	salt, e1 := unb64u(p[2])
	raw, e2 := unb64u(p[3])
	if e1 != nil || e2 != nil || len(salt) != 16 || len(raw) < 28 {
		return "", nil, nil, errMalformed
	}
	return s[:len(s)-len(p[3])-1], salt, raw, nil
}

const lockPrefix = "osfl.600000."

func pbkdf(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, 600000, 32)
}

// LockKey protects a key with a password, for backups. Its strength is the strength of the password.
func LockKey(key *Key, password string) (string, error) {
	salt, iv := random(16), random(12)
	wk, err := pbkdf(password, salt)
	if err != nil {
		return "", err
	}
	head := lockPrefix + b64u(salt)
	return head + "." + b64u(gcm(wk).Seal(iv, iv, []byte(key.Text()), []byte(head))), nil
}

// UnlockKey opens a key protected by [LockKey].
func UnlockKey(locked, password string) (*Key, error) {
	head, salt, raw, err := splitBox(locked, "osfl")
	if err != nil || !strings.HasPrefix(locked, lockPrefix) {
		return nil, errMalformed
	}
	wk, err := pbkdf(password, salt)
	if err != nil {
		return nil, err
	}
	text, err := unseal(wk, raw[:12], raw[12:], []byte(head), "wrong password or altered data")
	if err != nil {
		return nil, err
	}
	return ParseKey(string(text))
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

// CanonicalTx writes JSON data with sorted keys and no spaces, the same in every language. It accepts nil, bool,
// string, whole numbers up to 2^53-1, json.Number, slices, and maps with string keys. Fractions are refused: use
// the smallest unit or a string for amounts.
func CanonicalTx(tx any) (string, error) {
	var sb strings.Builder
	err := canonical(&sb, reflect.ValueOf(tx), 0)
	return sb.String(), err
}

var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]{1,3})?$`)

var errNotJSON = errors.New("osf: not JSON data: use maps, slices, strings, whole numbers and booleans")

func canonical(sb *strings.Builder, v reflect.Value, depth int) error {
	for v.Kind() == reflect.Interface && !v.IsNil() {
		v = v.Elem()
	}
	if !v.IsValid() || v.Kind() == reflect.Interface {
		sb.WriteString("null")
		return nil
	}
	if depth > 1000 {
		return errors.New("osf: data is nested too deeply")
	}
	if n, ok := v.Interface().(json.Number); ok {
		if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
			return integer(sb, i)
		}
		if len(n) > 1000 || !jsonNumber.MatchString(string(n)) { // the pattern also keeps the exponent small
			return errNotJSON
		}
		r, _ := new(big.Rat).SetString(string(n)) // exact: a float would round 499.99999999999999999 to 500
		if r == nil || !r.IsInt() || !r.Num().IsInt64() {
			return integer(sb, maxT+1)
		}
		return integer(sb, r.Num().Int64())
	}
	switch v.Kind() {
	case reflect.Bool:
		sb.WriteString(strconv.FormatBool(v.Bool()))
	case reflect.String:
		return quote(sb, v.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return integer(sb, v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return integer(sb, int64(min(v.Uint(), maxT+1)))
	case reflect.Float32, reflect.Float64: // encoding/json decodes every number as float64
		f := v.Float()
		if f != math.Trunc(f) || math.Abs(f) > maxT { // also true for NaN
			return integer(sb, maxT+1)
		}
		return integer(sb, int64(f))
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return errNotJSON // []byte has no agreed JSON form
		}
		if v.Kind() == reflect.Slice && v.IsNil() {
			sb.WriteString("null")
			return nil
		}
		sb.WriteByte('[')
		for i := range v.Len() {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := canonical(sb, v.Index(i), depth+1); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return errNotJSON
		}
		if v.IsNil() {
			sb.WriteString("null")
			return nil
		}
		keys := v.MapKeys() // byte order of UTF-8 is code point order
		slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := quote(sb, k.String()); err != nil {
				return err
			}
			sb.WriteByte(':')
			if err := canonical(sb, v.MapIndex(k), depth+1); err != nil {
				return err
			}
		}
		sb.WriteByte('}')
	default:
		return errNotJSON
	}
	return nil
}

func integer(sb *strings.Builder, i int64) error {
	if i > maxT || i < -maxT {
		return errors.New("osf: use whole numbers up to 2^53-1 (smallest unit) or strings for amounts")
	}
	sb.WriteString(dec(i))
	return nil
}

// quote escapes like JSON.stringify; encoding/json escapes more characters.
func quote(sb *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("osf: text is not valid UTF-8")
	}
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if j := strings.IndexByte("\"\\\b\f\n\r\t", c); j >= 0 {
			sb.WriteByte('\\')
			sb.WriteByte(`"\bfnrt`[j])
		} else if c < 0x20 {
			fmt.Fprintf(sb, `\u%04x`, c)
		} else {
			sb.WriteByte(c)
		}
	}
	sb.WriteByte('"')
	return nil
}

// SignTx signs a transaction; see [CanonicalTx] for the accepted data.
func SignTx(key *Key, tx any) (string, error) {
	c, err := CanonicalTx(tx)
	if err != nil {
		return "", err
	}
	return signAt(key, c, "tx", nowMs())
}

// TxVerifier accepts each signed transaction once. Set MaxAge before the first use.
type TxVerifier struct {
	MaxAge time.Duration // default 1 minute
	store  Store
	purge  atomic.Int64 // time of the next one, Unix milliseconds
}

// NewTxVerifier uses store to remember transactions; nil means memory.
func NewTxVerifier(store Store) *TxVerifier {
	return &TxVerifier{MaxAge: time.Minute, store: orMemory(store)}
}

// Accept reports whether token is a valid signature of tx that was not accepted before. The error is about the store or MaxAge;
// data that cannot be a transaction, such as an amount with a decimal point, gives false.
func (v *TxVerifier) Accept(key *Key, tx any, token string) (bool, error) {
	if v.MaxAge < 0 || v.MaxAge > 100*365*24*time.Hour {
		return false, errors.New("osf: MaxAge must be 0 to 100 years")
	}
	c, err := CanonicalTx(tx)
	if err != nil {
		return false, nil
	}
	if !verifyAt(key, c, token, "tx", true, v.MaxAge.Milliseconds(), nowMs()) {
		return false, nil
	}
	if now, due := nowMs(), v.purge.Load(); now >= due && v.purge.CompareAndSwap(due, now+60_000) {
		if err := v.store.Purge(); err != nil {
			return false, err
		}
	}
	return v.store.Add("tx", shaHex(token), "1", 2*v.MaxAge+2*time.Second, "")
}
