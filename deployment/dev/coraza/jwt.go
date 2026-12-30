package main

// api_security.jwt: only who holds a valid token (JWT, RFC 7519) gets to the application.
//
// A token is a text in three parts: which key and algorithm (header), who and until when
// (claims), and the signature of the provider over both. The keys to check it with are pasted
// into the settings (jwks) or fetched from the provider (jwks_url, jwks.go).
//
// Nothing in the token decides how it is checked. The algorithm has to be one of the site's
// and has to belong to the kind of key, so a public key is never taken for the secret of an
// HMAC. Keys or addresses of keys that a token brings along (jwk, jku, x5c, x5u) are never
// looked at, and an extension that must be understood (crit) refuses it.
//
// Checked: signature, exp (a token without an end is refused), nbf, and iss and aud when the
// site names them. Not checked: whether the provider has withdrawn the token, and what it
// allows. Every form in which an application might find another token than the one that was
// checked is refused: two headers, a header and a cookie that differ, a name twice in the
// claims.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type jwtCfg struct {
	Mode        string   `json:"mode"`         // off | monitor | block; missing = off
	Header      string   `json:"header"`       // missing = Authorization
	Cookie      string   `json:"cookie"`       // also looked for here
	Issuer      string   `json:"issuer"`       // "" = any
	Audience    []string `json:"audience"`     // one of them; none = any
	JWKSURL     string   `json:"jwks_url"`     // where the provider publishes its keys
	JWKS        string   `json:"jwks"`         // the keys themselves
	Algorithms  []string `json:"algorithms"`   // missing = RS256, ES256, EdDSA
	Leeway      *int     `json:"leeway"`       // seconds that clocks may differ; missing = 60
	ExemptPaths []string `json:"exempt_paths"` // need no token, with what is below them
}

const (
	jwtMostToken   = 8 << 10
	jwtMostLeeway  = 300
	jwtRemembered  = 10_000 // tokens of one site that are not checked again
	jwtSameKeyID   = 4      // keys with the same name that are tried
	jwtRetryAfter  = 10     // seconds
	jwtDefaultSkew = 60
)

type jwtRules struct {
	block    bool
	header   string // as Go writes it
	plain    string // see plainName; "" = the name has no letter that could be written in another way
	bearer   bool   // the header must say "Bearer"
	cookie   string
	issuer   string // without "/" at the end
	audience []string
	algs     []*jwtAlg
	leeway   int64
	exempt   []pathMatcher

	pasted  []jwtKey
	url     string       // "" = the keys do not change
	fetcher *jwksFetcher // set when the site goes live (jwksStore.attach)

	known checkedTokens
}

// compileJWT returns nil when it is off.
func compileJWT(cfg jwtCfg, report reportFunc) *jwtRules {
	at := func(field, message string) { report("api_security.jwt."+field, message) }
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "monitor" && mode != "block" {
		if mode != "" && mode != "off" {
			at("mode", "Unknown value, so tokens are not checked.")
		}
		return nil
	}
	j := &jwtRules{
		block: mode == "block", cookie: strings.TrimSpace(cfg.Cookie), issuer: strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/"),
		leeway: int64(numberWithin(cfg.Leeway, 0, jwtMostLeeway, jwtDefaultSkew, "leeway", at)),
	}
	if j.issuer == "" && strings.TrimSpace(cfg.Issuer) != "" {
		at("issuer", "This is no issuer, so tokens of every issuer are accepted.")
	}
	name := strings.TrimSpace(cfg.Header)
	switch {
	case name != "" && !isToken(name):
		at("header", "This is no name of a header, so Authorization is used.")
		name = ""
	case neverIdentity(plainName(name)), strings.EqualFold(name, "Cookie"):
		at("header", "No token arrives in this header, so Authorization is used.")
		name = ""
	}
	if name == "" {
		name = "Authorization"
	}
	if j.header = http.CanonicalHeaderKey(name); strings.Contains(plainName(name), "-") {
		j.plain = plainName(name)
	}
	j.bearer = j.header == "Authorization"
	if j.cookie != "" && !isToken(j.cookie) {
		at("cookie", "This is no name of a cookie, so only the header is read.")
		j.cookie = ""
	}
	for _, name := range cfg.Audience {
		if name = strings.TrimSpace(name); name != "" {
			j.audience = append(j.audience, name)
		}
	}
	if len(cfg.Audience) > 0 && len(j.audience) == 0 {
		at("audience", "The list has only empty entries, so tokens for every application are accepted.")
	}
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = []string{"RS256", "ES256", "EdDSA"}
	}
	for i, name := range cfg.Algorithms {
		alg := jwtAlgNamed(strings.TrimSpace(name))
		if alg == nil {
			at("algorithms["+itoa(i)+"]", "Not possible, so it is not accepted. Possible: "+jwtAlgNames()+".")
		} else if !slices.Contains(j.algs, alg) {
			j.algs = append(j.algs, alg)
		}
	}
	if len(j.algs) == 0 {
		at("algorithms", "No usable algorithm in the list, so every token is refused.")
	}
	for i, path := range cfg.ExemptPaths {
		field := "exempt_paths[" + itoa(i) + "]"
		if path = strings.TrimSpace(path); path == "" {
			continue
		}
		m, problem := newPathMatcher("prefix", path, false)
		if problem != "" {
			at(field, problem+" So this path needs a token.")
			continue
		}
		if strings.ContainsAny(path, "*?") {
			at(field, "The characters * and ? have no meaning here. Write how the path begins.")
		}
		if strings.Trim(path, "/") == "" {
			at(field, "This is every page, so no request needs a token.")
		}
		j.exempt = append(j.exempt, m)
	}
	j.compileKeys(cfg, at)
	return j
}

func (j *jwtRules) compileKeys(cfg jwtCfg, at reportFunc) {
	if text := strings.TrimSpace(cfg.JWKS); text != "" {
		keys, problems, err := parseJWKS([]byte(text))
		for _, problem := range problems {
			at("jwks", problem)
		}
		if err != nil {
			at("jwks", "The keys cannot be used: "+err.Error()+".")
		}
		j.pasted = keys
	}
	if address := strings.TrimSpace(cfg.JWKSURL); address != "" {
		problem, usable := jwksAddress(address)
		if problem != "" {
			at("jwks_url", problem)
		}
		if usable {
			j.url = address
		}
	}
	switch {
	case j.url != "":
	case len(j.pasted) == 0:
		at("jwks_url", "There are no keys, so no token can be checked. Write jwks_url or jwks.")
	case !slices.ContainsFunc(j.pasted, func(k jwtKey) bool { return slices.ContainsFunc(j.algs, k.fits) }):
		at("jwks", "None of the keys fits the algorithms, so every token is refused.")
	}
}

// isToken: a name as headers and cookies have it.
func isToken(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(c rune) bool {
		return c <= ' ' || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", c)
	})
}

// ---- Algorithms --------------------------------------------------------------------------

// jwtAlg is one way to sign. HMAC and "none" are missing on purpose.
type jwtAlg struct {
	name string
	hash crypto.Hash
	pss  bool
	bits int // of the curve; 0 = RSA or Ed25519
}

var jwtAlgs = []*jwtAlg{
	{name: "RS256", hash: crypto.SHA256}, {name: "RS384", hash: crypto.SHA384}, {name: "RS512", hash: crypto.SHA512},
	{name: "PS256", hash: crypto.SHA256, pss: true}, {name: "PS384", hash: crypto.SHA384, pss: true}, {name: "PS512", hash: crypto.SHA512, pss: true},
	{name: "ES256", hash: crypto.SHA256, bits: 256}, {name: "ES384", hash: crypto.SHA384, bits: 384}, {name: "ES512", hash: crypto.SHA512, bits: 521},
	{name: "EdDSA"},
}

// jwtAlgNamed: names are written exactly like this (RFC 7515, 4.1.1).
func jwtAlgNamed(name string) *jwtAlg {
	if name == "Ed25519" { // its new name, RFC 9864
		name = "EdDSA"
	}
	for _, alg := range jwtAlgs {
		if alg.name == name {
			return alg
		}
	}
	return nil
}

func jwtAlgNames() string {
	var names []string
	for _, alg := range jwtAlgs {
		names = append(names, alg.name)
	}
	return strings.Join(names, ", ")
}

// verify checks a signature. The key fits already.
func (alg *jwtAlg) verify(key any, signed, signature []byte) bool {
	if k, ok := key.(ed25519.PublicKey); ok {
		return alg.hash == 0 && ed25519.Verify(k, signed, signature)
	}
	h := alg.hash.New()
	h.Write(signed)
	digest := h.Sum(nil)
	switch k := key.(type) {
	case *rsa.PublicKey:
		if alg.pss {
			return rsa.VerifyPSS(k, alg.hash, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(k, alg.hash, digest, signature) == nil
	case *ecdsa.PublicKey:
		// Two numbers of the length of the curve, not the ASN.1 of certificates.
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*size {
			return false
		}
		return ecdsa.Verify(k, digest, new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:]))
	}
	return false
}

// ---- A request ---------------------------------------------------------------------------

// jwtResult is why a token was refused, also for the metric.
type jwtResult int

const (
	jwtValid jwtResult = iota
	jwtKnown           // checked before
	jwtMissing
	jwtSeveral
	jwtMalformed
	jwtAlgorithm
	jwtUnknownKey
	jwtSignature
	jwtExpired
	jwtNotYet
	jwtIssuer
	jwtAudience
	jwtNoKeys
	jwtResults // how many there are
)

var jwtTexts = [jwtResults]struct{ label, reason string }{
	jwtValid: {"valid", ""}, jwtKnown: {"remembered", ""},
	jwtMissing:    {"missing", "the token is missing"},
	jwtSeveral:    {"several", "more than one token"},
	jwtMalformed:  {"malformed", "the token is badly formed"},
	jwtAlgorithm:  {"algorithm", "the algorithm of the token is not allowed"},
	jwtUnknownKey: {"unknown_key", "no key fits the token"},
	jwtSignature:  {"signature", "the signature of the token is wrong"},
	jwtExpired:    {"expired", "the token has expired"},
	jwtNotYet:     {"not_yet_valid", "the token is not valid yet"},
	jwtIssuer:     {"issuer", "the token is from another issuer"},
	jwtAudience:   {"audience", "the token is for another application"},
	jwtNoKeys:     {"no_keys", "there are no keys to check the token with"},
}

// jwtChecks counts for /metrics.
var jwtChecks [jwtResults]atomic.Int64

// check returns the refusal of a request without a valid token: refused, or observed when the
// site only watches.
func (j *jwtRules) check(r *http.Request) (refused, observed *refusal) {
	if j == nil || j.isExempt(r) {
		return nil, nil
	}
	token, result := j.find(r)
	if result == jwtValid {
		var err error
		if result, err = j.judge(r, token); err != nil {
			busy := errNoTurn // also for a visitor who left, and reads no answer
			_ = errors.As(err, &busy)
			return &refusal{status: http.StatusServiceUnavailable, threat: overloadThreat, busy: busy}, nil
		}
	}
	jwtChecks[result].Add(1)
	if result == jwtValid || result == jwtKnown {
		return nil, nil
	}
	no := &refusal{status: http.StatusUnauthorized, threat: "jwt", reason: jwtTexts[result].reason}
	if result == jwtNoKeys {
		no.status, no.retryAfter = http.StatusServiceUnavailable, jwtRetryAfter
	}
	if j.block {
		return no, nil
	}
	return nil, no
}

// isExempt: a path that an origin might read in another way needs a token.
func (j *jwtRules) isExempt(r *http.Request) bool {
	if len(j.exempt) == 0 {
		return false
	}
	path, ok := unambiguousPath(r)
	if !ok {
		return false
	}
	for i := range j.exempt {
		if j.exempt[i].matchesAny([]string{path}) {
			return true
		}
	}
	return false
}

// find returns the one token of a request.
func (j *jwtRules) find(r *http.Request) (token string, result jwtResult) {
	// A header that "Connection" names never reaches the application.
	header := withoutNamedHeaders(r).Header
	if values := header[j.header]; len(values) > 1 {
		return "", jwtSeveral
	} else if len(values) == 1 {
		token = strings.TrimSpace(values[0])
		if scheme, rest, found := strings.Cut(token, " "); found && strings.EqualFold(scheme, "Bearer") {
			token = strings.TrimSpace(rest)
		} else if j.bearer && token != "" {
			return "", jwtMalformed // another kind of login
		}
	}
	if j.plain != "" { // X_Token is the same as X-Token for many applications
		for name := range header {
			if len(name) == len(j.header) && name != j.header && plainName(name) == j.plain {
				return "", jwtSeveral
			}
		}
	}
	if j.cookie != "" {
		for _, value := range cookieValues(r, func(name string) bool { return name == j.cookie }) {
			if token != "" && value != "" && value != token {
				return "", jwtSeveral
			}
			token = max(token, value) // one of them is empty, or they are the same
		}
	}
	if token == "" {
		return "", jwtMissing
	}
	return token, jwtValid
}

// judge checks a token, or remembers that it was checked. An error means that it was not
// checked for lack of processors.
func (j *jwtRules) judge(r *http.Request, token string) (jwtResult, error) {
	if len(token) > jwtMostToken {
		return jwtMalformed, nil
	}
	sum := sha256.Sum256([]byte(token))
	keys := j.keys()
	if j.known.has(sum, keys, time.Now().Unix()) {
		return jwtKnown, nil
	}
	if keys == nil && len(j.pasted) == 0 {
		// The site may have been live for less than a second.
		if keys = j.fetcher.wait(r.Context()); keys == nil {
			return jwtNoKeys, nil
		}
	}
	for again := true; ; again = false {
		var result jwtResult
		var until int64
		var otherKey bool
		if err := inTurn(r, turn{}, func() { result, until, otherKey = j.verify(token, keys, time.Now().Unix()) }); err != nil {
			return 0, err
		}
		if result == jwtValid {
			j.known.add(sum, keys, until, time.Now().Unix())
		}
		if !otherKey || !again {
			return result, nil
		}
		// The provider may have new keys. Nobody holds a turn while waiting for them.
		newer := j.fetcher.refresh(r.Context(), keys)
		if newer == keys {
			return result, nil
		}
		keys = newer
	}
}

// keys returns the fetched ones; nil = there are none.
func (j *jwtRules) keys() *keySet {
	if j.fetcher == nil {
		return nil
	}
	return j.fetcher.set.Load()
}

// up: tokens can be checked.
func (j *jwtRules) up() bool { return len(j.pasted) > 0 || j.keys() != nil }

// verify checks everything about a token at the time now. until is when it ends, with leeway.
// otherKey: a key that is not known yet could change the result.
func (j *jwtRules) verify(token string, fetched *keySet, now int64) (result jwtResult, until int64, otherKey bool) {
	signed := strings.LastIndexByte(token, '.')
	head, body, ok := strings.Cut(token[:max(0, signed)], ".")
	if !ok || strings.Contains(body, ".") {
		return jwtMalformed, 0, false
	}
	signature, ok1 := strictBase64(token[signed+1:])
	header, ok2 := jwtObject(head)
	claims, ok3 := jwtObject(body)
	if _, critical := header["crit"]; !ok1 || !ok2 || !ok3 || critical {
		return jwtMalformed, 0, false
	}
	name, ok := jsonString(header["alg"])
	alg := jwtAlgNamed(name)
	if !ok || alg == nil || !slices.Contains(j.algs, alg) {
		return jwtAlgorithm, 0, false
	}
	// Some libraries write null when they have no name for the key.
	kid, named := "", header["kid"] != nil && string(header["kid"]) != "null"
	if named {
		if kid, ok = jsonString(header["kid"]); !ok {
			return jwtMalformed, 0, false
		}
	}
	keys := j.candidates(alg, kid, named, fetched)
	if len(keys) == 0 {
		return jwtUnknownKey, 0, true
	}
	if !slices.ContainsFunc(keys, func(k *jwtKey) bool { return alg.verify(k.public, []byte(token[:signed]), signature) }) {
		return jwtSignature, 0, true // some providers change a key and leave it its name
	}
	result, until = j.judgeClaims(claims, now)
	return result, until, false
}

// candidates finds the key that a token names. Without a name, or when the key has none, only
// one may fit; the same key in jwks and at jwks_url is one.
func (j *jwtRules) candidates(alg *jwtAlg, kid string, named bool, fetched *keySet) (keys []*jwtKey) {
	var unnamed, all []*jwtKey // up to two different ones, because then neither is taken
	look := func(list []jwtKey) {
		for i := range list {
			k := &list[i]
			if !k.fits(alg) {
				continue
			}
			if len(all) == 0 || len(all) == 1 && !all[0].same(k) {
				all = append(all, k)
			}
			switch {
			case !k.named:
				if len(unnamed) == 0 || len(unnamed) == 1 && !unnamed[0].same(k) {
					unnamed = append(unnamed, k)
				}
			case named && k.kid == kid && len(keys) < jwtSameKeyID:
				keys = append(keys, k)
			}
		}
	}
	look(j.pasted)
	if fetched != nil {
		look(fetched.keys)
	}
	switch {
	case len(keys) > 0:
		return keys
	case named && len(unnamed) == 1:
		return unnamed
	case !named && len(all) == 1:
		return all
	}
	return nil
}

func (j *jwtRules) judgeClaims(claims map[string]json.RawMessage, now int64) (jwtResult, int64) {
	end, ok := jsonTime(claims["exp"])
	if !ok {
		return jwtMalformed, 0 // also when there is none
	}
	until := end + j.leeway
	if now >= until {
		return jwtExpired, 0
	}
	if claims["nbf"] != nil {
		if start, ok := jsonTime(claims["nbf"]); !ok {
			return jwtMalformed, 0
		} else if now < start-j.leeway {
			return jwtNotYet, 0
		}
	}
	if j.issuer != "" {
		if from, ok := jsonString(claims["iss"]); !ok || strings.TrimRight(from, "/") != j.issuer {
			return jwtIssuer, 0
		}
	}
	if len(j.audience) > 0 {
		var list []string
		if one, ok := jsonString(claims["aud"]); ok {
			list = []string{one}
		} else if json.Unmarshal(claims["aud"], &list) != nil {
			return jwtAudience, 0
		}
		if !slices.ContainsFunc(list, func(name string) bool { return slices.Contains(j.audience, name) }) {
			return jwtAudience, 0
		}
	}
	return jwtValid, until
}

// ---- Reading -----------------------------------------------------------------------------

// strictBase64 accepts one way to write the bytes. Otherwise one token had many texts.
func strictBase64(text string) ([]byte, bool) {
	if text == "" || strings.ContainsAny(text, "\r\n") { // the decoder skips these
		return nil, false
	}
	out, err := base64.RawURLEncoding.Strict().DecodeString(text)
	return out, err == nil
}

// jwtObject reads the header or the claims. A name that is there twice, at any level, refuses
// them, because applications differ in which one they take.
func jwtObject(text string) (map[string]json.RawMessage, bool) {
	raw, ok := strictBase64(text)
	if !ok || !utf8.Valid(raw) || !uniqueNames(raw) {
		return nil, false
	}
	var object map[string]json.RawMessage // names count exactly as they are written
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, false
	}
	return object, true
}

const jwtNesting = 32

func uniqueNames(text []byte) bool {
	in := json.NewDecoder(bytes.NewReader(text))
	in.UseNumber()
	var open []map[string]bool // nil = a list
	isName := false
	for {
		part, err := in.Token()
		if err != nil {
			return len(open) == 0 && in.InputOffset() > 0 // Unmarshal finds what else is wrong
		}
		switch part {
		case json.Delim('{'), json.Delim('['):
			if len(open) == jwtNesting {
				return false
			}
			var names map[string]bool
			if part == json.Delim('{') {
				names = map[string]bool{}
			}
			open = append(open, names)
			isName = names != nil
			continue
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		default:
			if isName {
				name, _ := part.(string)
				names := open[len(open)-1]
				if names[name] {
					return false
				}
				names[name], isName = true, false
				continue
			}
		}
		isName = len(open) > 0 && open[len(open)-1] != nil
	}
}

func jsonString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var text string
	return text, json.Unmarshal(raw, &text) == nil
}

// jsonTime reads seconds since 1970, which may have a fraction.
func jsonTime(raw json.RawMessage) (int64, bool) {
	var n float64
	if len(raw) == 0 || raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') || json.Unmarshal(raw, &n) != nil || math.Abs(n) > 1<<53 {
		return 0, false
	}
	return int64(math.Floor(n)), true
}

// ---- What was checked before --------------------------------------------------------------

// checkedTokens remembers valid tokens, because a signature costs more than everything else.
type checkedTokens struct {
	mu sync.RWMutex
	by map[[sha256.Size]byte]checkedToken
}

type checkedToken struct {
	until int64
	keys  *keySet // with other keys it is checked again
}

func (c *checkedTokens) has(sum [sha256.Size]byte, keys *keySet, now int64) bool {
	c.mu.RLock()
	t, ok := c.by[sum]
	c.mu.RUnlock()
	return ok && t.keys == keys && now < t.until
}

func (c *checkedTokens) add(sum [sha256.Size]byte, keys *keySet, until, now int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.by == nil {
		c.by = map[[sha256.Size]byte]checkedToken{}
	}
	if _, known := c.by[sum]; !known && len(c.by) >= jwtRemembered {
		c.makeRoom(keys, now)
	}
	c.by[sum] = checkedToken{until, keys}
}

// makeRoom forgets what is of no use any more among some of them, and one in any case.
func (c *checkedTokens) makeRoom(keys *keySet, now int64) {
	looked := 0
	for sum, t := range c.by {
		if looked == 0 || now >= t.until || t.keys != keys {
			delete(c.by, sum)
		}
		if looked++; looked == 20 {
			return
		}
	}
}

// ---- Metrics -----------------------------------------------------------------------------

func (e *engine) writeJWTMetrics(m *metricWriter) {
	m.metric("jwt_checks_total", "counter", "Requests by the result of the check of their token.")
	for i := range jwtChecks {
		m.add(float64(jwtChecks[i].Load()), "result", jwtTexts[i].label)
	}
	m.metric("jwks_up", "gauge", "1 when a site has keys to check tokens with.")
	rt, written := e.current.Load(), 0
	for _, sh := range rt.handlers {
		if sh.apiSec != nil && sh.apiSec.jwt != nil && written < maxStatSites {
			m.add(boolMetric(sh.apiSec.jwt.up()), "site", sh.domain)
			written++
		}
	}
}
