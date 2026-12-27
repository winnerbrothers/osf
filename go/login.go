// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

package osf

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Passwordless mutual login (spec section 8). The three messages are JSON, the same in every language.
type (
	// LoginHello is the client's first message.
	LoginHello struct {
		User  string `json:"user"`
		Nonce string `json:"nonce"`
	}
	// LoginChallenge is the server's reply. It proves that the server has the user's key.
	LoginChallenge struct {
		ID    string `json:"id"`
		Nonce string `json:"nonce"`
		Time  int64  `json:"time"`
		Proof string `json:"proof"`
	}
	// LoginAnswer proves that the client has the key.
	LoginAnswer struct {
		ID   string `json:"id"`
		Time int64  `json:"time"`
		Tag  string `json:"tag"`
	}
)

func isNonce(s string) bool {
	b, err := unhex(s)
	return err == nil && len(b) == 32
}

// LoginClient logs one user in. It handles one login at a time; use one client per goroutine.
type LoginClient struct {
	// Site is the address this program is connected to, e.g. "https://example.com". Login takes it from its URL if it is
	// empty. Never take it from the server's answer.
	Site        string
	user, nonce string
	key         *Key
}

func NewLoginClient(user string, key *Key) *LoginClient { return &LoginClient{user: user, key: key} }

// Start begins a login. Send the result to the server.
func (c *LoginClient) Start() LoginHello {
	c.nonce = hex.EncodeToString(random(32))
	return LoginHello{c.user, c.nonce}
}

// Answer verifies the server first and only then makes our own proof. Call it as soon as the challenge arrives.
// The error is ErrServerNotAuthentic if the server does not have this user's key.
func (c *LoginClient) Answer(ch LoginChallenge) (LoginAnswer, error) { return c.answer(ch, c.Site) }

func (c *LoginClient) answer(ch LoginChallenge, site string) (LoginAnswer, error) {
	arrived, cn := time.Now(), c.nonce
	if cn == "" {
		return LoginAnswer{}, errors.New("osf: call Start first")
	}
	c.nonce = ""
	if !isNonce(ch.Nonce) {
		return LoginAnswer{}, fmt.Errorf("%w: malformed server answer", ErrServerNotAuthentic)
	}
	u := shaHex(c.user)
	if !VerifyTag(c.key, ch.Time, ch.Nonce, ch.Proof, "login-s", u+"|"+ch.ID+"|"+cn+"|"+site) {
		return LoginAnswer{}, fmt.Errorf("%w: server proof is wrong or made for another site", ErrServerNotAuthentic)
	}
	t := ch.Time + time.Since(arrived).Milliseconds() // the server's clock; ours does not matter
	g, err := Tag(c.key, t, cn, "login-c", u+"|"+ch.ID+"|"+ch.Nonce+"|"+site)
	return LoginAnswer{ch.ID, t, g}, err
}

// origin gives scheme and host as browsers write them; the port only if it is not the default one.
func origin(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && !(scheme == "https" && p == "443") && !(scheme == "http" && p == "80") {
		host += ":" + p
	}
	return scheme + "://" + host, nil
}

// Login does the whole login over HTTP: it posts JSON to two URLs of your server and decodes the JSON reply of the
// second one into result, which may be nil. A nil hc means http.DefaultClient; use one with a cookie jar if your
// server sends the session as a cookie.
func (c *LoginClient) Login(ctx context.Context, hc *http.Client, challengeURL, loginURL string, result any) error {
	if hc == nil {
		hc = http.DefaultClient
	}
	post := func(to string, in, out any) error {
		body, err := json.Marshal(in)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode < 200 || res.StatusCode > 299 {
			return &Rejected{fmt.Sprintf("login refused (HTTP %d)", res.StatusCode)}
		}
		if out == nil {
			return nil
		}
		return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
	}
	var ch LoginChallenge
	if err := post(challengeURL, c.Start(), &ch); err != nil {
		return err
	}
	site := c.Site
	if site == "" {
		var err error
		if site, err = origin(challengeURL); err != nil {
			return err
		}
	}
	a, err := c.answer(ch, site)
	if err != nil {
		return err
	}
	return post(loginURL, a, result)
}

// Store keeps the server's data. [MemoryStore] is for one process; for several processes implement these methods
// over your database. A ttl of 0 means forever. Expired entries count as absent.
type Store interface {
	// Put writes or replaces an entry.
	Put(kind, id, val string, ttl time.Duration, group string) error
	// Add writes an entry only if there is none and reports whether it did. It must be atomic.
	Add(kind, id, val string, ttl time.Duration, group string) (bool, error)
	Get(kind, id string) (val string, ok bool, err error)
	// Take reads and deletes. It must be atomic: only one caller may get the value.
	Take(kind, id string) (val string, ok bool, err error)
	Delete(kind, id string) (bool, error)
	DeleteGroup(kind, group string) (int, error)
	// Purge removes expired entries.
	Purge() error
}

type storeKey struct{ kind, id string }
type storeEntry struct {
	val, group string
	exp        time.Time // zero: never
}

// MemoryStore keeps data in memory. The zero value is ready to use.
type MemoryStore struct {
	mu sync.Mutex
	m  map[storeKey]storeEntry
}

func orMemory(s Store) Store {
	if s == nil {
		return &MemoryStore{}
	}
	return s
}

// get returns a live entry. The caller holds the lock.
func (s *MemoryStore) get(k storeKey) (storeEntry, bool) {
	e, ok := s.m[k]
	return e, ok && (e.exp.IsZero() || time.Now().Before(e.exp))
}

func (s *MemoryStore) put(k storeKey, val string, ttl time.Duration, group string) {
	e := storeEntry{val: val, group: group}
	if ttl != 0 {
		e.exp = time.Now().Add(ttl)
	}
	if s.m == nil {
		s.m = map[storeKey]storeEntry{}
	}
	s.m[k] = e
}

func (s *MemoryStore) Put(kind, id, val string, ttl time.Duration, group string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.put(storeKey{kind, id}, val, ttl, group)
	return nil
}

func (s *MemoryStore) Add(kind, id, val string, ttl time.Duration, group string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := storeKey{kind, id}
	if _, ok := s.get(k); ok {
		return false, nil
	}
	s.put(k, val, ttl, group)
	return true, nil
}

func (s *MemoryStore) Get(kind, id string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.get(storeKey{kind, id}); ok {
		return e.val, true, nil
	}
	return "", false, nil
}

func (s *MemoryStore) Take(kind, id string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := storeKey{kind, id}
	e, ok := s.get(k)
	delete(s.m, k)
	if !ok {
		return "", false, nil
	}
	return e.val, true, nil
}

func (s *MemoryStore) Delete(kind, id string) (bool, error) {
	_, ok, err := s.Take(kind, id)
	return ok, err
}

func (s *MemoryStore) DeleteGroup(kind, group string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, e := range s.m {
		if k.kind == kind && e.group == group {
			delete(s.m, k)
			n++
		}
	}
	return n, nil
}

func (s *MemoryStore) Purge() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.m {
		if _, ok := s.get(k); !ok {
			delete(s.m, k)
		}
	}
	return nil
}

// LoginServer checks logins and keeps sessions. Set the fields before the first use.
type LoginServer struct {
	Delta      time.Duration // oldest answer accepted, default 5 seconds
	SessionTTL time.Duration // default 12 hours; 0: until Logout, LogoutEverywhere, ReplaceKey or Remove
	// Site is the address users connect to, e.g. "https://example.com". Set it: without it, a site that relays messages
	// between a user and this server in real time can take over the login.
	Site   string
	master *Key
	store  Store
	change sync.Mutex // one change of an account at a time
}

// NewLoginServer makes a server. The master key encrypts user keys at rest: keep it out of the database.
// A nil store means memory.
func NewLoginServer(master *Key, store Store) *LoginServer {
	return &LoginServer{Delta: 5 * time.Second, SessionTTL: 12 * time.Hour, master: master, store: orMemory(store)}
}

func validUser(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 256
}

// Enroll creates a user and returns the user's key. Deliver it once over HTTPS.
func (s *LoginServer) Enroll(user string) (*Key, error) {
	k := NewKey()
	if err := s.EnrollKey(user, k); err != nil {
		return nil, err
	}
	return k, nil
}

// isName: such a name can take part in a meeting with this server.
func (s *LoginServer) isName(user string) bool {
	return validUser(user) && utf8.RuneCountInString(user) <= 128 && !strings.ContainsAny(user, "|\n") && user != s.Site
}

// EnrollKey creates a user who already has a key. An existing user gives ErrAlreadyEnrolled. A name has 1 to 128
// characters without "|" and line breaks and differs from Site; any other gives a [Rejected] error.
func (s *LoginServer) EnrollKey(user string, key *Key) error {
	if !s.isName(user) {
		return errMalformed
	}
	ok, err := s.store.Add("user", shaHex(user), EncryptAAD(s.master, []byte(key.Text()), "user|"+user), 0, "")
	if err == nil && !ok {
		err = fmt.Errorf("%w: %q", ErrAlreadyEnrolled, user)
	}
	return err
}

func (s *LoginServer) IsEnrolled(user string) (bool, error) {
	_, ok, err := s.store.Get("user", shaHex(user))
	return ok, err
}

// ReplaceKey gives an existing user a new key in one step and ends all of the user's sessions. Ask for a login with the
// old key first; a session alone should not be enough. An unknown user gives a [Rejected] error.
func (s *LoginServer) ReplaceKey(user string, key *Key) error {
	s.change.Lock() // a user removed in between must not come back
	defer s.change.Unlock()
	ok, err := s.IsEnrolled(user)
	if err != nil {
		return err
	}
	if !ok {
		return &Rejected{"no such user"}
	}
	if err := s.store.Put("user", shaHex(user), EncryptAAD(s.master, []byte(key.Text()), "user|"+user), 0, ""); err != nil {
		return err
	}
	_, err = s.LogoutEverywhere(user)
	return err
}

// Remove deletes a user and ends all of the user's sessions.
func (s *LoginServer) Remove(user string) error {
	s.change.Lock()
	defer s.change.Unlock()
	_, e1 := s.store.Delete("user", shaHex(user))
	_, e2 := s.LogoutEverywhere(user)
	return errors.Join(e1, e2)
}

// userKey returns nil if there is no such user.
func (s *LoginServer) userKey(user string) (*Key, error) {
	rec, ok, err := s.store.Get("user", shaHex(user))
	if err != nil || !ok {
		return nil, err
	}
	return s.openKey(user, rec)
}

func (s *LoginServer) openKey(user, rec string) (*Key, error) {
	text, err := DecryptAAD(s.master, rec, "user|"+user)
	if err != nil {
		return nil, err
	}
	return ParseKey(string(text))
}

// Challenge replies to the client's first message. An unknown user gets a reply that looks like any other.
func (s *LoginServer) Challenge(h LoginHello) (LoginChallenge, error) {
	if !validUser(h.User) || !isNonce(h.Nonce) {
		return LoginChallenge{}, errMalformed
	}
	if err := s.store.Purge(); err != nil {
		return LoginChallenge{}, err
	}
	key, err := s.userKey(h.User)
	if err != nil {
		return LoginChallenge{}, err
	}
	if key == nil {
		key = newKey(0, s.master.mac("dummy|", h.User))
	}
	c := LoginChallenge{ID: hex.EncodeToString(random(16)), Nonce: hex.EncodeToString(random(32)), Time: nowMs()}
	rec, err := json.Marshal([]any{h.User, h.Nonce, c.Nonce, c.Time})
	if err != nil {
		return LoginChallenge{}, err
	}
	if err := s.store.Put("chal", c.ID, string(rec), time.Minute, ""); err != nil {
		return LoginChallenge{}, err
	}
	c.Proof, err = Tag(key, c.Time, c.Nonce, "login-s", shaHex(h.User)+"|"+c.ID+"|"+h.Nonce+"|"+s.Site)
	return c, err
}

var (
	errLogin   = &Rejected{"login refused"}
	errSession = &Rejected{"not logged in"}
)

// Login checks the client's answer and returns a session token. Every refusal gives the same [Rejected] error.
func (s *LoginServer) Login(a LoginAnswer) (session string, err error) {
	rec, ok, err := s.store.Take("chal", a.ID) // single use, consumed even on failure
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errLogin
	}
	var user, cn, sn string
	var ts int64
	if err := json.Unmarshal([]byte(rec), &[]any{&user, &cn, &sn, &ts}); err != nil {
		return "", err
	}
	u := shaHex(user)
	enrolled, ok, err := s.store.Get("user", u)
	if err != nil {
		return "", err
	}
	if !ok || a.Time < ts {
		return "", errLogin
	}
	key, err := s.openKey(user, enrolled)
	if err != nil {
		return "", err
	}
	age := nowMs() - a.Time
	if age < -1000 || age > s.Delta.Milliseconds() ||
		!VerifyTag(key, a.Time, cn, a.Tag, "login-c", u+"|"+a.ID+"|"+sn+"|"+s.Site) {
		return "", errLogin
	}
	return s.openSession(user, enrolled)
}

// openSession makes a session for a user whose stored key was enrolled when the login began.
func (s *LoginServer) openSession(user, enrolled string) (string, error) {
	u, token := shaHex(user), hex.EncodeToString(random(32)) // only its hash is stored
	if err := s.store.Put("sess", shaHex(token), user, s.SessionTTL, u); err != nil {
		return "", err
	}
	if now, ok, err := s.store.Get("user", u); err != nil || !ok || now != enrolled { // key replaced or user removed meanwhile
		_, e := s.Logout(token)
		return "", errors.Join(errLogin, err, e)
	}
	return token, nil
}

// Meet makes the server's side of a [Meeting] (spec section 10) with this user, whose program calls
// RequestMeeting(key, user, site, act, data). Name the acts to allow, for example "login"; without any, none is allowed.
// When the meeting is Ready, call [LoginServer.Session] for a login, or [LoginServer.Holds] before carrying out another act.
// A name that nobody has is refused like a wrong key. The suite is X25519, which browsers have; Delta is that of the server.
func (s *LoginServer) Meet(user string, acts ...string) (*Meeting, error) {
	if s.Site == "" {
		return nil, errors.New("osf: LoginServer.Site is needed: it is this server's name in a meeting")
	}
	if !s.isName(user) {
		return nil, errMalformed
	}
	rec, ok, err := s.store.Get("user", shaHex(user))
	if err != nil {
		return nil, err
	}
	key := newKey(0, s.master.mac("dummy|", user))
	if ok {
		if key, err = s.openKey(user, rec); err != nil {
			return nil, err
		}
	}
	m, err := AcceptMeeting(key, s.Site, user, acts)
	if err != nil {
		return nil, err
	}
	m.Suite, m.Delta, m.user, m.enrolled = SuiteX25519, s.Delta, user, rec
	return m, nil
}

// Holds reports whether the planets of a meeting made by Meet have met and are alive and the user still has the same key.
// Call it for every act, in the same lock or database transaction that carries the act out.
func (s *LoginServer) Holds(m *Meeting) (bool, error) {
	if !m.Ready() || !m.Alive() || m.enrolled == "" {
		return false, nil
	}
	now, ok, err := s.store.Get("user", shaHex(m.user))
	return err == nil && ok && now == m.enrolled, err
}

// Session returns a session token after a meeting for the act "login". Every refusal gives the same [Rejected] error.
func (s *LoginServer) Session(m *Meeting) (string, error) {
	ok, err := s.Holds(m)
	if err != nil {
		return "", err
	}
	if !ok || m.Act() != "login" {
		return "", errLogin
	}
	if err := s.store.Purge(); err != nil {
		return "", err
	}
	return s.openSession(m.user, m.enrolled)
}

// WhoAmI returns the user of a session, or a [Rejected] error if the session is unknown or expired.
func (s *LoginServer) WhoAmI(session string) (string, error) {
	if !isNonce(session) {
		return "", errSession
	}
	user, ok, err := s.store.Get("sess", shaHex(session))
	if err == nil && !ok {
		err = errSession
	}
	return user, err
}

// Logout ends a session and reports whether it existed.
func (s *LoginServer) Logout(session string) (bool, error) {
	if !isNonce(session) {
		return false, nil
	}
	return s.store.Delete("sess", shaHex(session))
}

// LogoutEverywhere ends all sessions of a user and returns how many there were.
func (s *LoginServer) LogoutEverywhere(user string) (int, error) {
	return s.store.DeleteGroup("sess", shaHex(user))
}
