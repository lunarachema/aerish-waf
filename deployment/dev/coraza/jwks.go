package main

// The keys of the provider for api_security.jwt: reading them (JWK, RFC 7517), and fetching
// them from jwks_url in the background.
//
//   - Fetched when the site goes live and then every hour, and when a token names a key that
//     nobody knows or its signature does not fit the key, at most once a minute. However many
//     requests wait for that, it is one fetch.
//   - The last good keys stay in use without end while the provider cannot be reached. They
//     are not kept over a restart; who needs that pastes them into jwks as well.
//   - Sites with the same address share one fetcher. It ends with the last of them.
//   - Addresses are limited as for origins: private networks yes, the machine of the WAF and
//     the services of a cloud no. That is decided after the name was looked up. Without
//     encryption only in a private network, because who can change the keys gets in.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	jwksMostBytes   = 1 << 20
	jwksMostKeys    = 100
	jwksMostAddress = 2048
	jwksMostHops    = 3
	jwksMostBits    = 8192 // RSA; larger ones only cost time

	jwksTimeout = 5 * time.Second
	jwksEvery   = time.Hour
)

// Tests change these.
var (
	jwksPause = time.Minute     // between two fetches for unknown keys, and after a failure
	jwksFirst = 5 * time.Second // before the second attempt while there are no keys at all
)

// ---- Keys --------------------------------------------------------------------------------

type jwtKey struct {
	kid    string
	named  bool
	alg    string // "" = every one for this kind of key
	public any    // *rsa.PublicKey, *ecdsa.PublicKey or ed25519.PublicKey
}

func (k *jwtKey) isFor(alg *jwtAlg) bool {
	switch key := k.public.(type) {
	case *rsa.PublicKey:
		return alg.hash != 0 && alg.bits == 0
	case *ecdsa.PublicKey:
		return alg.bits == key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return alg.hash == 0
	}
	return false
}

// fits: the key may be used with this algorithm.
func (k jwtKey) fits(alg *jwtAlg) bool { return k.isFor(alg) && (k.alg == "" || k.alg == alg.name) }

// same: it is the same key, whatever its name.
func (k *jwtKey) same(other *jwtKey) bool {
	public, ok := k.public.(interface{ Equal(crypto.PublicKey) bool })
	return ok && public.Equal(other.public)
}

type jwk struct {
	Kty    string   `json:"kty"`
	Kid    *string  `json:"kid"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Alg    string   `json:"alg"`
	Crv    string   `json:"crv"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
	D      string   `json:"d"`
	K      string   `json:"k"`
}

// parseJWKS reads a set of keys, or a single one. problems names each key that is left out;
// an error means that none is left.
func parseJWKS(text []byte) (keys []jwtKey, problems []string, err error) {
	var set struct {
		Keys *[]json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(text, &set) != nil {
		return nil, nil, errors.New("this is no JSON object with keys")
	}
	list := []json.RawMessage{text}
	if set.Keys != nil {
		list = *set.Keys
	}
	if len(list) > jwksMostKeys {
		return nil, nil, fmt.Errorf("there are more than %d keys", jwksMostKeys)
	}
	for i, raw := range list {
		var k jwk
		problem := "it cannot be read"
		if json.Unmarshal(raw, &k) == nil {
			var key jwtKey
			if key, problem = k.key(); problem == "" {
				keys = append(keys, key)
			}
			if k.D != "" && k.Kty != "oct" {
				problems = append(problems, fmt.Sprintf("Key %d holds the private part as well. Remove it: only who signs tokens may have it.", i+1))
			}
		}
		if problem != "" {
			problems = append(problems, fmt.Sprintf("Key %d is not used: %s.", i+1, problem))
		}
	}
	if len(keys) == 0 {
		return nil, problems, errors.New("there is no usable key")
	}
	return keys, problems, nil
}

func (k *jwk) key() (key jwtKey, problem string) {
	if k.Use != "" && k.Use != "sig" || len(k.KeyOps) > 0 && !slices.Contains(k.KeyOps, "verify") {
		return key, "it is not for signatures"
	}
	switch k.Kty {
	case "RSA":
		key.public, problem = k.rsa()
	case "EC":
		key.public, problem = k.ec()
	case "OKP":
		x, ok := keyBytes(k.X)
		if k.Crv != "Ed25519" {
			return key, "only Ed25519 is possible for the kind OKP"
		} else if !ok || len(x) != ed25519.PublicKeySize {
			return key, "it is badly formed"
		}
		key.public = ed25519.PublicKey(x)
	case "oct":
		return key, "a shared secret (HMAC) is not possible, because who can check tokens could make them as well"
	default:
		return key, "its kind (kty) is not known"
	}
	if problem != "" {
		return key, problem
	}
	if k.Kid != nil {
		key.kid, key.named = *k.Kid, true
	}
	if k.Alg != "" {
		alg := jwtAlgNamed(k.Alg)
		if alg == nil || !key.isFor(alg) {
			return key, "its algorithm (alg) is not possible"
		}
		key.alg = alg.name
	}
	return key, ""
}

func (k *jwk) rsa() (any, string) {
	n, ok1 := keyBytes(k.N)
	e, ok2 := keyBytes(k.E)
	e = bytes.TrimLeft(e, "\x00")
	if !ok1 || !ok2 || len(e) == 0 || len(e) > 4 {
		return nil, "it is badly formed"
	}
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	switch bits := key.N.BitLen(); {
	case bits < 2048:
		return nil, fmt.Sprintf("it has %d bits, and 2048 are the least", bits)
	case bits > jwksMostBits:
		return nil, fmt.Sprintf("it has %d bits, and %d are the most", bits, jwksMostBits)
	case key.N.Bit(0) == 0 || key.E < 3 || key.E&1 == 0 || key.E > 1<<31-1:
		return nil, "it is badly formed"
	}
	return key, ""
}

func (k *jwk) ec() (any, string) {
	var curve elliptic.Curve
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, "its curve (crv) is not possible"
	}
	x, ok1 := keyBytes(k.X)
	y, ok2 := keyBytes(k.Y)
	size := (curve.Params().BitSize + 7) / 8
	if !ok1 || !ok2 || len(x) > size || len(y) > size {
		return nil, "it is badly formed"
	}
	point := make([]byte, 1+2*size) // some providers leave zeros at the start away
	point[0] = 4
	copy(point[1+size-len(x):], x)
	copy(point[1+2*size-len(y):], y)
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, "it is badly formed"
	}
	return key, ""
}

// keyBytes is more generous than strictBase64: it reads what the owner or the provider wrote.
func keyBytes(text string) ([]byte, bool) {
	text = strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(text, "="))
	out, err := base64.RawURLEncoding.DecodeString(text)
	return out, err == nil && len(out) > 0
}

// ---- Addresses ---------------------------------------------------------------------------

// jwksAddress says what is wrong with an address, and whether it can be used in spite of it.
func jwksAddress(address string) (problem string, usable bool) {
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Hostname() == "" || len(address) > jwksMostAddress || u.Scheme != "https" && u.Scheme != "http":
		return "This is no address like https://login.example.com/keys, so it is not used.", false
	case u.User != nil:
		return "An address with a user name is not possible, so it is not used.", false
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !authMayDial(ip) {
		return "Keys are not fetched from the machine of the WAF itself or from the services of a cloud, so it is not used.", false
	}
	if u.Scheme == "http" {
		return "Without https the keys are only fetched when the server is in a private network.", true
	}
	return "", true
}

var (
	errJWKSPlain    = errors.New("without https it has to be in a private network")
	errJWKSRedirect = errors.New("it sends to another server")
)

// jwksClient fetches from one address. Every connection is new: an hour lies between two.
func jwksClient(address string) *http.Client {
	plain := !strings.HasPrefix(strings.ToLower(address), "https:")
	allowed := func(_, address string, _ syscall.RawConn) error {
		to, err := netip.ParseAddrPort(address)
		if err != nil || !authMayDial(to.Addr()) {
			return errOwnMachine
		}
		if ip := to.Addr().Unmap(); plain && !ip.IsPrivate() && !ip.IsLoopback() { // the latter only in tests
			return errJWKSPlain
		}
		return nil
	}
	return &http.Client{
		Timeout: jwksTimeout,
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: jwksTimeout, Control: allowed}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:      true,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			first := via[0].URL
			if len(via) > jwksMostHops || !strings.EqualFold(r.URL.Host, first.Host) || r.URL.Scheme != first.Scheme {
				return errJWKSRedirect
			}
			return nil
		},
	}
}

// ---- Fetching ----------------------------------------------------------------------------

// keySet is one answer of a provider. It never changes; other keys are another set.
type keySet struct {
	keys []jwtKey
	sum  [sha256.Size]byte
}

type jwksStore struct {
	mu       sync.Mutex
	fetchers map[string]*jwksFetcher
	work     sync.WaitGroup // tests wait for the end of all
}

type jwksFetcher struct {
	store   *jwksStore
	address string
	users   int // sites; under store.mu
	stop    context.CancelFunc

	set  atomic.Pointer[keySet] // the last good one; nil = none so far
	wake chan struct{}          // a token does not fit the keys

	mu      sync.Mutex
	began   time.Time     // the last fetch
	running chan struct{} // closed when the fetch ends; nil = there is none
}

// attach gives a site that goes live its keys. /validate never gets here, so nobody can have
// addresses fetched by asking whether settings work.
func (s *jwksStore) attach(sh *siteHandler) {
	if sh.apiSec == nil || sh.apiSec.jwt == nil || sh.apiSec.jwt.url == "" || sh.apiSec.jwt.fetcher != nil {
		return
	}
	address := sh.apiSec.jwt.url
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fetchers[address]
	if f == nil {
		ctx, stop := context.WithCancel(context.Background())
		f = &jwksFetcher{store: s, address: address, stop: stop, wake: make(chan struct{}, 1), began: time.Now(), running: make(chan struct{})}
		if s.fetchers == nil {
			s.fetchers = map[string]*jwksFetcher{}
		}
		s.fetchers[address] = f
		s.work.Go(func() { f.run(ctx) })
	}
	f.users++
	sh.apiSec.jwt.fetcher = f
}

// detachKeys is called once, when the last request of a replaced or removed site has ended.
func (sh *siteHandler) detachKeys() {
	if sh.apiSec == nil || sh.apiSec.jwt == nil || sh.apiSec.jwt.fetcher == nil {
		return
	}
	f := sh.apiSec.jwt.fetcher
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	if f.users--; f.users == 0 {
		f.stop()
		delete(f.store.fetchers, f.address)
	}
}

func (f *jwksFetcher) run(ctx context.Context) {
	client, pause := jwksClient(f.address), jwksFirst
	for {
		err := f.fetch(ctx, client)
		f.mu.Lock()
		close(f.running)
		f.running = nil
		f.mu.Unlock()
		next := jwksEvery
		if ctx.Err() == nil && err != nil {
			logSeldom("keys for tokens from " + shownAddress(f.address) + ": " + err.Error())
			if next = jwksPause; f.set.Load() == nil {
				next, pause = pause, min(2*pause, jwksPause)
			}
		}
		timer := time.NewTimer(next)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-f.wake: // refresh has set running
			timer.Stop()
			continue
		case <-timer.C:
		}
		f.mu.Lock()
		if f.running == nil { // else refresh was a moment faster
			f.began, f.running = time.Now(), make(chan struct{})
		} else {
			<-f.wake
		}
		f.mu.Unlock()
	}
}

func (f *jwksFetcher) fetch(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.address, nil)
	if err != nil {
		return errors.New("the address does not work")
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	req.Header.Set("User-Agent", "aerish-waf")
	resp, err := client.Do(req)
	if err != nil {
		var where *url.Error // it repeats the whole address, which may hold a secret
		if errors.As(err, &where) {
			err = where.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the answer has the status %d", resp.StatusCode)
	}
	text, err := io.ReadAll(io.LimitReader(resp.Body, jwksMostBytes+1))
	if err != nil {
		return errors.New("the answer broke off")
	} else if len(text) > jwksMostBytes {
		return errors.New("the answer is larger than 1 MB")
	}
	before, sum := f.set.Load(), sha256.Sum256(text)
	if before != nil && before.sum == sum {
		return nil // the checked tokens stay valid
	}
	keys, problems, err := parseJWKS(text)
	if err != nil {
		return err
	}
	for _, problem := range problems[:min(len(problems), 5)] {
		logSeldom("keys for tokens from " + shownAddress(f.address) + ": " + problem)
	}
	f.set.Store(&keySet{keys, sum})
	return nil
}

// refresh is for a token that no key in known fits: it returns the set after a fetch, which
// it may start. It returns known when there is nothing newer, or not yet the time to ask again.
func (f *jwksFetcher) refresh(ctx context.Context, known *keySet) *keySet {
	if f == nil {
		return known
	}
	if set := f.set.Load(); set != known {
		return set
	}
	f.mu.Lock()
	if f.running == nil && time.Since(f.began) >= jwksPause {
		f.began, f.running = time.Now(), make(chan struct{})
		f.wake <- struct{}{} // it has room for the one that running allows
	}
	f.mu.Unlock()
	return f.wait(ctx)
}

// wait returns the keys after the fetch that is running, if one is.
func (f *jwksFetcher) wait(ctx context.Context) *keySet {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	running := f.running
	f.mu.Unlock()
	if running != nil {
		timer := time.NewTimer(jwksTimeout)
		defer timer.Stop()
		select {
		case <-running:
		case <-ctx.Done():
		case <-timer.C:
		}
	}
	return f.set.Load()
}
