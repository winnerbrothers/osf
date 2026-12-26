// Working login site, from the directory go: go run ./examples/weblogin  ->  http://localhost:8425
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	osf "github.com/winnerbrothers/osf/go"
)

const life = 30 * time.Second

type open struct {
	m   *osf.Meeting
	end time.Time
}

var (
	srv      *osf.LoginServer
	mu       sync.Mutex
	meetings = map[string]open{} // one server process keeps them
	errGone  = errors.New("the planets are gone")
)

func env(name, other string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return other
}

// take returns a meeting and removes it from the map, so that only one call at a time can use it.
func take(id string) *osf.Meeting {
	mu.Lock()
	defer mu.Unlock()
	for k, o := range meetings {
		if time.Now().After(o.end) {
			delete(meetings, k)
		}
	}
	o := meetings[id]
	delete(meetings, id)
	return o.m
}

type message struct {
	User string `json:"user,omitempty"`
	ID   string `json:"id,omitempty"`
	M    string `json:"m"`
}

// meet handles one message of a login; a login takes four calls. The session is empty until the last one.
func meet(in message) (out message, session string, err error) {
	m := take(in.ID)
	if in.ID == "" {
		if m, err = srv.Meet(in.User, "login"); err != nil {
			return
		}
	}
	if m == nil {
		return out, "", errGone
	}
	msg, err := hex.DecodeString(in.M)
	if err != nil {
		return
	}
	reply, err := m.Step(msg) // an error without the user's key
	if err != nil {
		return
	}
	if reply != nil {
		number := make([]byte, 16)
		rand.Read(number)
		out = message{ID: hex.EncodeToString(number), M: hex.EncodeToString(reply)}
		mu.Lock()
		meetings[out.ID] = open{m, time.Now().Add(life)}
		mu.Unlock()
		return
	}
	if session, err = srv.Session(m); err != nil {
		return
	}
	last, err := m.Finish(nil) // both planets are gone
	return message{M: hex.EncodeToString(last)}, session, err
}

func answer(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, text string) {
	answer(w, code, map[string]string{"error": text})
}

func cookie(w http.ResponseWriter, session string) { // add Secure when served over https
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func post(path string, f func(w http.ResponseWriter, in message, sid string)) {
	http.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") { // keeps other sites' forms out
			fail(w, http.StatusUnsupportedMediaType, "json only")
			return
		}
		var in message
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 10_000)).Decode(&in); err != nil {
			fail(w, http.StatusBadRequest, "bad request")
			return
		}
		sid := ""
		if c, err := r.Cookie("sid"); err == nil {
			sid = c.Value
		}
		f(w, in, sid)
	})
}

func main() {
	port := env("PORT", "8425")
	// The master key encrypts all user keys. In production set OSF_MASTER_KEY and give NewLoginServer a Store over your database.
	master := osf.NewKey()
	if text := os.Getenv("OSF_MASTER_KEY"); text != "" {
		var err error
		if master, err = osf.ParseKey(text); err != nil {
			log.Fatal(err)
		}
	}
	srv = osf.NewLoginServer(master, nil)
	srv.Site = env("OSF_SITE", "http://localhost:"+port) // the address users type; stops a site that relays logins to this server

	for path, file := range map[string]string{"/{$}": "../examples/web/login.html", "/osf.js": "../js/osf.js"} {
		http.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, file) })
	}
	post("/enroll", func(w http.ResponseWriter, in message, _ string) {
		key, err := srv.Enroll(in.User)
		if errors.Is(err, osf.ErrAlreadyEnrolled) {
			fail(w, http.StatusConflict, "이미 있는 아이디입니다")
		} else if err != nil {
			fail(w, http.StatusBadRequest, "bad request")
		} else {
			answer(w, http.StatusOK, map[string]string{"key": key.Text()})
		}
	})
	post("/meet", func(w http.ResponseWriter, in message, _ string) {
		out, session, err := meet(in)
		if err != nil {
			fail(w, http.StatusUnauthorized, "로그인이 거부되었습니다")
			return
		}
		if session != "" {
			cookie(w, session)
		}
		answer(w, http.StatusOK, out)
	})
	post("/me", func(w http.ResponseWriter, _ message, sid string) {
		if user, err := srv.WhoAmI(sid); err == nil {
			answer(w, http.StatusOK, map[string]any{"user": user})
		} else {
			answer(w, http.StatusOK, map[string]any{"user": nil})
		}
	})
	post("/logout", func(w http.ResponseWriter, _ message, sid string) {
		srv.Logout(sid)
		cookie(w, "")
		answer(w, http.StatusOK, struct{}{})
	})
	fmt.Printf("http://localhost:%s  (Ctrl+C to stop)\n", port)
	log.Fatal(http.ListenAndServe("127.0.0.1:"+port, nil))
}
