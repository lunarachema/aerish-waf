package main

// Sign-in with name and password (HTTP Basic). The Authorization header goes on to the
// application, as with ingress-nginx.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	maxPasswordBytes  = 1024 // the time of a check grows with the length
	passwordMemory    = time.Minute
	maxRememberedPass = 4096
)

type compiledBasic struct {
	challenge string // for WWW-Authenticate
	users     map[string]*passwordHash
	hashes    []*passwordHash // the same, to pick one for a name that does not exist
}

// compile returns a problem when nobody could sign in. note says what is wrong with single
// users; it holds no names and no hashes, because it goes to the log.
func (b *basicAuth) compile() (c *compiledBasic, note, problem string) {
	c = &compiledBasic{challenge: basicChallenge(b.Realm), users: map[string]*passwordHash{}}
	unusable, why := 0, ""
	seen := map[string]bool{}
	for _, u := range b.Users {
		if seen[u.Name] {
			continue // the first line of a htpasswd file counts
		}
		seen[u.Name] = true
		h, err := parsePasswordHash(strings.TrimSpace(u.Hash))
		if err == nil && (u.Name == "" || strings.Contains(u.Name, ":")) {
			err = fmt.Errorf("a user name is empty or contains a colon")
		}
		if err != nil {
			unusable, why = unusable+1, err.Error()
			continue
		}
		c.users[u.Name] = h
		c.hashes = append(c.hashes, h)
	}
	switch {
	case len(b.Users) == 0:
		return nil, "", "the list of users is empty"
	case len(c.users) == 0:
		return nil, "", "no user can sign in: " + why
	case unusable > 0:
		note = fmt.Sprintf("%d of %d users cannot sign in: %s", unusable, len(seen), why)
	}
	return c, note, ""
}

func basicChallenge(realm string) string {
	realm = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(realm))
	if realm == "" {
		realm = "Sign in"
	}
	return `Basic realm="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(realm) + `", charset="UTF-8"`
}

type signInResult int

const (
	signInNo signInResult = iota
	signInYes
	signInBusy // too many checks are waiting
)

func (c *compiledBasic) check(r *http.Request) signInResult {
	name, password, ok := r.BasicAuth()
	if !ok || len(password) > maxPasswordBytes {
		return signInNo
	}
	h, known := c.users[name], true
	if h == nil {
		// The same work as for a real user, or the time would tell which names exist.
		h, known = c.hashes[passwordKey("", name, "")[0]%byte(min(len(c.hashes), 255))], false
	}
	if !h.slow {
		return signedIn(h.verify([]byte(password)) && known)
	}
	key := passwordKey(h.text, name, password)
	if remembered.has(key) {
		return signedIn(known)
	}
	if !hashSlots.acquire(r.Context()) {
		return signInBusy
	}
	defer hashSlots.release()
	if remembered.has(key) { // another request of the same visitor was faster
		return signedIn(known)
	}
	if !h.verify([]byte(password)) || !known {
		return signInNo
	}
	remembered.add(key)
	return signInYes
}

func signedIn(ok bool) signInResult {
	if ok {
		return signInYes
	}
	return signInNo
}

// ---- Slow checks -------------------------------------------------------------------------

// hashSlots: at most half of the CPUs check passwords, so a flood of them leaves the rest
// for all other visitors.
var hashSlots = slots{free: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)), wait: 3 * time.Second}

type slots struct {
	free chan struct{}
	wait time.Duration
}

func (s *slots) acquire(ctx context.Context) bool {
	select {
	case s.free <- struct{}{}:
		return true
	default:
	}
	limit := time.NewTimer(s.wait)
	defer limit.Stop()
	select {
	case s.free <- struct{}{}:
		return true
	case <-limit.C:
	case <-ctx.Done():
	}
	return false
}

func (s *slots) release() { <-s.free }

// remembered holds the last successful checks. A browser sends the password with every
// request, and bcrypt is slow on purpose. The key covers the stored hash, so a changed
// password counts at once.
var remembered = passwordMemo{until: map[[sha256.Size]byte]time.Time{}}

type passwordMemo struct {
	mu    sync.Mutex
	until map[[sha256.Size]byte]time.Time
}

func (m *passwordMemo) has(key [sha256.Size]byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return time.Now().Before(m.until[key])
}

func (m *passwordMemo) add(key [sha256.Size]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if len(m.until) >= maxRememberedPass {
		for k, until := range m.until {
			if !now.Before(until) {
				delete(m.until, k)
			}
		}
	}
	for k := range m.until { // still full: any one has to go
		if len(m.until) < maxRememberedPass {
			break
		}
		delete(m.until, k)
	}
	m.until[key] = now.Add(passwordMemory)
}

var passwordSecret = func() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return b
}()

// passwordKey is of no use outside this process: no password can be found from it.
func passwordKey(parts ...string) (key [sha256.Size]byte) {
	h := hmac.New(sha256.New, passwordSecret)
	var size [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(size[:], uint64(len(p)))
		h.Write(size[:])
		h.Write([]byte(p))
	}
	h.Sum(key[:0])
	return key
}
