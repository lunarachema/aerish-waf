package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The examples of the standards. The keys and tokens are theirs.
const (
	rfcPayload  = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
	rfcRSAKey   = `{"kty":"RSA","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB"}`
	rfcES256Key = `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
	rfcES512Key = `{"kty":"EC","crv":"P-521","x":"AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk","y":"ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2"}`
	rfcEdKey    = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
)

var rfcTokens = map[string]struct{ name, key, token string }{
	"RFC 7515 A.2": {"RS256", rfcRSAKey, "eyJhbGciOiJSUzI1NiJ9." + rfcPayload + ".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"},
	"RFC 7515 A.3": {"ES256", rfcES256Key, "eyJhbGciOiJFUzI1NiJ9." + rfcPayload + ".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"},
	"RFC 7515 A.4": {"ES512", rfcES512Key, "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA.AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn"},
	"RFC 8037 A.4": {"EdDSA", rfcEdKey, "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"},
}

func TestJWTVectors(t *testing.T) {
	for name, c := range rfcTokens {
		keys, problems, err := parseJWKS([]byte(c.key))
		if err != nil || len(problems) > 0 {
			t.Fatalf("%s: %v %v", name, err, problems)
		}
		at := strings.LastIndexByte(c.token, '.')
		signature, ok := strictBase64(c.token[at+1:])
		if !ok || !jwtAlgNamed(c.name).verify(keys[0].public, []byte(c.token[:at]), signature) {
			t.Errorf("%s: refused", name)
		}
		for _, alg := range jwtAlgs { // the same signature is nothing under another name
			if alg.name != c.name && keys[0].fits(alg) && alg.verify(keys[0].public, []byte(c.token[:at]), signature) {
				t.Errorf("%s: accepted as %s", name, alg.name)
			}
		}
		signature[5] ^= 1
		if jwtAlgNamed(c.name).verify(keys[0].public, []byte(c.token[:at]), signature) {
			t.Errorf("%s: a changed signature was accepted", name)
		}
	}
	// The first two are whole tokens, only of the year 2011.
	for _, name := range []string{"RFC 7515 A.2", "RFC 7515 A.3"} {
		c := rfcTokens[name]
		a, _ := apiRulesFrom(t, textOf(object{"jwt": object{"mode": "block", "jwks": c.key, "issuer": "joe"}}))
		if result, until, _ := a.jwt.verify(c.token, nil, 1300819379); result != jwtValid || until != 1300819440 {
			t.Errorf("%s: %s %d", name, jwtTexts[result].label, until)
		}
		if result, _, _ := a.jwt.verify(c.token, nil, 1300819440); result != jwtExpired {
			t.Errorf("%s, now: %s", name, jwtTexts[result].label)
		}
	}
}

// tokenMaker is a provider for tests.
type tokenMaker struct {
	alg, kid string
	key      crypto.Signer
}

var testSigners = sync.OnceValue(func() map[string]tokenMaker {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	return map[string]tokenMaker{
		"rsa": {"RS256", "rsa", r}, "pss": {"PS384", "rsa", r}, "other": {"RS256", "other", other},
		"p256": {"ES256", "p256", p256}, "p384": {"ES384", "p384", p384}, "ed": {"EdDSA", "ed", ed},
	}
})

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (m tokenMaker) jwk() object {
	k := object{"kid": m.kid}
	switch pub := m.key.Public().(type) {
	case *rsa.PublicKey:
		k["kty"], k["n"], k["e"] = "RSA", b64(pub.N.Bytes()), "AQAB"
	case *ecdsa.PublicKey:
		point, _ := pub.Bytes()
		half := len(point) / 2
		k["kty"], k["crv"], k["x"], k["y"] = "EC", pub.Params().Name, b64(point[1:1+half]), b64(point[1+half:])
	case ed25519.PublicKey:
		k["kty"], k["crv"], k["x"] = "OKP", "Ed25519", b64(pub)
	}
	return k
}

func keysOf(makers ...string) string {
	var list []object
	for _, name := range makers {
		list = append(list, testSigners()[name].jwk())
	}
	return textOf(object{"keys": list})
}

func (m tokenMaker) sign(header, claims string) string {
	text := b64([]byte(header)) + "." + b64([]byte(claims))
	alg := jwtAlgNamed(m.alg)
	digest, options := []byte(text), crypto.SignerOpts(alg.hash)
	if alg.hash != 0 {
		h := alg.hash.New()
		h.Write(digest)
		digest = h.Sum(nil)
	}
	if alg.pss {
		options = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: alg.hash}
	}
	signature, err := m.key.Sign(rand.Reader, digest, options)
	if err != nil {
		panic(err)
	}
	if k, ok := m.key.(*ecdsa.PrivateKey); ok {
		var pair struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(signature, &pair); err != nil {
			panic(err)
		}
		size := (k.Params().BitSize + 7) / 8
		signature = append(pair.R.FillBytes(make([]byte, size)), pair.S.FillBytes(make([]byte, size))...)
	}
	return text + "." + b64(signature)
}

func (m tokenMaker) token(claims string) string {
	return m.sign(textOf(object{"alg": m.alg, "kid": m.kid, "typ": "JWT"}), claims)
}

func goodClaims() string {
	return fmt.Sprintf(`{"iss":"https://login.test/","aud":["portal","raport"],"exp":%d,"nbf":%d,"sub":"10234"}`, time.Now().Unix()+600, time.Now().Unix()-5)
}

func TestJWTChecks(t *testing.T) {
	s, now := testSigners(), time.Now().Unix()
	rules, problems := apiRulesFrom(t, textOf(object{"jwt": object{
		"mode": "block", "cookie": "sesi", "issuer": "https://login.test", "audience": []string{"portal"}, "jwks": keysOf("rsa", "p256", "p384", "ed", "other"),
		"algorithms": []string{"RS256", "PS384", "ES256", "ES384", "EdDSA"}, "leeway": 30, "exempt_paths": []string{"/masuk", "/umum/"},
	}}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	claims := func(changes ...string) string {
		text := goodClaims()
		for i := 0; i+1 < len(changes); i += 2 {
			if !strings.Contains(text, changes[i]) {
				t.Fatalf("no %q in %s", changes[i], text)
			}
			text = strings.Replace(text, changes[i], changes[i+1], 1)
		}
		return text
	}
	exp, nbf := fmt.Sprintf(`"exp":%d`, now+600), fmt.Sprintf(`"nbf":%d`, now-5)
	fixed := fmt.Sprintf(`{"iss":"https://login.test","aud":"portal",%s,%s}`, exp, nbf)
	with := func(from, to string) string { return s["p256"].token(strings.Replace(fixed, from, to, 1)) }
	good := s["p256"].token(claims())
	head := func(header string) string { return s["p256"].sign(header, claims()) }
	bearer := func(token string) *http.Request {
		return request("GET", "/nilai", "", "Authorization", "Bearer "+token)
	}
	p256 := s["p256"].key.(*ecdsa.PrivateKey)
	unsigned := good[:strings.LastIndexByte(good, '.')]
	unsignedEd := s["ed"].token(claims())
	unsignedEd = unsignedEd[:strings.LastIndexByte(unsignedEd, '.')]
	digest := sha256.Sum256([]byte(unsigned))
	asASN1, _ := ecdsa.SignASN1(rand.Reader, p256, digest[:])
	hmacWith := func(secret []byte) string {
		text := b64([]byte(`{"alg":"HS256","kid":"rsa"}`)) + "." + b64([]byte(claims()))
		h := hmac.New(sha256.New, secret)
		h.Write([]byte(text))
		return text + "." + b64(h.Sum(nil))
	}
	public := s["rsa"].key.Public().(*rsa.PublicKey)
	attacker := tokenMaker{"ES256", "p256", func() crypto.Signer { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }()}

	for name, c := range map[string]struct {
		r    *http.Request
		want jwtResult
	}{
		"RS256": {bearer(s["rsa"].token(claims())), jwtValid}, "PS384": {bearer(s["pss"].token(claims())), jwtValid},
		"ES256": {bearer(good), jwtValid}, "ES384": {bearer(s["p384"].token(claims())), jwtValid}, "EdDSA": {bearer(s["ed"].token(claims())), jwtValid},
		"new name of EdDSA": {bearer(s["ed"].sign(`{"alg":"Ed25519","kid":"ed"}`, claims())), jwtValid},
		"case of Bearer":    {request("GET", "/", "", "Authorization", "bearer   "+good), jwtValid},
		"cookie":            {request("GET", "/", "", "Cookie", "a=b; sesi="+good), jwtValid},
		"both the same":     {request("GET", "/", "", "Cookie", "sesi="+good, "Authorization", "Bearer "+good), jwtValid},

		"nothing":            {request("GET", "/nilai", ""), jwtMissing},
		"empty":              {request("GET", "/", "", "Authorization", " ", "Cookie", "sesi="), jwtMissing},
		"other cookie":       {request("GET", "/", "", "Cookie", "Sesi="+good), jwtMissing},
		"Basic":              {request("GET", "/", "", "Authorization", "Basic dTpw", "Cookie", "sesi="+good), jwtMalformed},
		"no Bearer":          {request("GET", "/", "", "Authorization", good), jwtMalformed},
		"two in one":         {bearer(good + ", Bearer " + good), jwtMalformed},
		"two headers":        {request("GET", "/", "", "Authorization", "Bearer "+good, "Authorization", "Bearer "+good), jwtSeveral},
		"both different":     {request("GET", "/", "", "Cookie", "sesi="+s["ed"].token(claims()), "Authorization", "Bearer "+good), jwtSeveral},
		"two cookies":        {request("GET", "/", "", "Cookie", "sesi="+good+"; sesi=x"), jwtSeveral},
		"removed on the way": {request("GET", "/", "", "Authorization", "Bearer "+good, "Connection", "Authorization"), jwtMissing},

		"too long":          {bearer(s["p256"].token(claims(`"sub":"`, `"sub":"`+strings.Repeat("x", 8<<10)))), jwtMalformed},
		"two parts":         {bearer(unsigned), jwtMalformed},
		"four parts":        {bearer(good + ".x"), jwtMalformed},
		"five parts":        {bearer("a.b.c.d.e"), jwtMalformed},
		"dots":              {bearer(".."), jwtMalformed},
		"no dot":            {bearer("abc"), jwtMalformed},
		"no signature":      {bearer(unsigned + "."), jwtMalformed},
		"padding":           {bearer(good + "=="), jwtMalformed},
		"other alphabet":    {bearer(strings.Replace(good, ".", "+.", 1)), jwtMalformed},
		"other last letter": {bearer(good[:len(good)-1] + string(good[len(good)-1]+1)), jwtMalformed},
		"header is a list":  {bearer(head(`["alg","ES256"]`)), jwtMalformed},
		"header twice":      {bearer(head(`{"alg":"none","alg":"ES256","kid":"p256"}`)), jwtMalformed},
		"header behind":     {bearer(head(`{"alg":"ES256","kid":"p256"} {}`)), jwtMalformed},
		"no JSON":           {bearer(head(`{alg:"ES256"}`)), jwtMalformed},
		"claims twice":      {bearer(with(exp, `"exp":1,`+exp)), jwtMalformed},
		"twice, escaped":    {bearer(with(exp, `"\u0065xp":1,`+exp)), jwtMalformed},
		"twice, deep":       {bearer(with(exp, `"r":[{"a":1,"a":2}],`+exp)), jwtMalformed},
		"same name apart":   {bearer(with(exp, `"r":[{"a":1},{"a":{"a":2}}],"a":0,`+exp)), jwtValid},
		"too deep":          {bearer(with(exp, `"r":`+strings.Repeat("[", 40)+strings.Repeat("]", 40)+","+exp)), jwtMalformed},
		"no UTF-8":          {bearer(with(exp, "\"r\":\"\xff\","+exp)), jwtMalformed},
		"crit":              {bearer(head(`{"alg":"ES256","kid":"p256","crit":["exp"]}`)), jwtMalformed},
		"crit is null":      {bearer(head(`{"alg":"ES256","kid":"p256","crit":null}`)), jwtMalformed},
		"kid is a number":   {bearer(head(`{"alg":"ES256","kid":256}`)), jwtMalformed},

		"none":                {bearer(b64([]byte(`{"alg":"none"}`)) + "." + b64([]byte(claims())) + ".eA"), jwtAlgorithm},
		"None":                {bearer(head(`{"alg":"None","kid":"p256"}`)), jwtAlgorithm},
		"lower case":          {bearer(head(`{"alg":"es256","kid":"p256"}`)), jwtAlgorithm},
		"no alg":              {bearer(head(`{"kid":"p256"}`)), jwtAlgorithm},
		"HMAC with n":         {bearer(hmacWith(public.N.Bytes())), jwtAlgorithm},
		"HMAC with the JWK":   {bearer(hmacWith([]byte(textOf(s["rsa"].jwk())))), jwtAlgorithm},
		"possible, not here":  {bearer(tokenMaker{"RS512", "rsa", s["rsa"].key}.token(claims())), jwtAlgorithm},
		"RSA key, ES256":      {bearer(head(`{"alg":"ES256","kid":"rsa"}`)), jwtUnknownKey},
		"curve and algorithm": {bearer(head(`{"alg":"ES384","kid":"p256"}`)), jwtUnknownKey},
		"unknown kid":         {bearer(head(`{"alg":"ES256","kid":"p-256"}`)), jwtUnknownKey},
		"no kid, two fit":     {bearer(s["rsa"].sign(`{"alg":"RS256"}`, claims())), jwtUnknownKey},
		"kid is null":         {bearer(head(`{"alg":"ES256","kid":null}`)), jwtValid},
		"kid null, two fit":   {bearer(s["rsa"].sign(`{"alg":"RS256","kid":null}`, claims())), jwtUnknownKey},
		"no kid, one fits":    {bearer(head(`{"alg":"ES256"}`)), jwtValid},

		"PKCS1 as PSS":    {bearer(tokenMaker{"RS256", "rsa", s["rsa"].key}.sign(`{"alg":"PS384","kid":"rsa"}`, claims())), jwtSignature},
		"key of another":  {bearer(tokenMaker{"RS256", "rsa", s["other"].key}.token(claims())), jwtSignature},
		"own key in jwk":  {bearer(attacker.sign(textOf(object{"alg": "ES256", "kid": "p256", "jwk": attacker.jwk()}), claims())), jwtSignature},
		"own key at jku":  {bearer(attacker.sign(`{"alg":"ES256","kid":"p256","jku":"https://evil.test/keys","x5u":"https://evil.test/a.pem","x5c":["MII="]}`, claims())), jwtSignature},
		"jku, but good":   {bearer(head(`{"alg":"ES256","kid":"p256","jku":"https://evil.test/keys"}`)), jwtValid},
		"changed claims":  {bearer(strings.Join([]string{strings.Split(good, ".")[0], b64([]byte(fixed)), strings.Split(good, ".")[2]}, ".")), jwtSignature},
		"ASN.1":           {bearer(unsigned + "." + b64(asASN1)), jwtSignature},
		"zeros":           {bearer(unsigned + "." + b64(make([]byte, 64))), jwtSignature},
		"short signature": {bearer(unsigned + "." + b64(make([]byte, 20))), jwtSignature},
		"long signature":  {bearer(good + "AAAA"), jwtSignature},
		"short, Ed25519":  {bearer(unsignedEd + "." + b64(make([]byte, 40))), jwtSignature},

		"expired":          {bearer(with(exp, fmt.Sprintf(`"exp":%d`, now-31))), jwtExpired},
		"just expired":     {bearer(with(exp, fmt.Sprintf(`"exp":%d.5`, now-10))), jwtValid},
		"no end":           {bearer(with(exp, `"a":1`)), jwtMalformed},
		"end is a text":    {bearer(with(exp, fmt.Sprintf(`"exp":"%d"`, now+600))), jwtMalformed},
		"end is null":      {bearer(with(exp, `"exp":null`)), jwtMalformed},
		"end is far":       {bearer(with(exp, `"exp":1e300`)), jwtMalformed},
		"end, other case":  {bearer(with(exp, fmt.Sprintf(`"EXP":%d`, now+600))), jwtMalformed},
		"not yet":          {bearer(with(nbf, fmt.Sprintf(`"nbf":%d`, now+300))), jwtNotYet},
		"almost":           {bearer(with(nbf, fmt.Sprintf(`"nbf":%d`, now+20))), jwtValid},
		"start is a text":  {bearer(with(nbf, `"nbf":"x"`)), jwtMalformed},
		"no start":         {bearer(with(nbf, `"a":1`)), jwtValid},
		"other issuer":     {bearer(with("login.test", "login.test.evil")), jwtIssuer},
		"no issuer":        {bearer(with(`"iss"`, `"is"`)), jwtIssuer},
		"issuer is a list": {bearer(with(`"https://login.test"`, `["https://login.test"]`)), jwtIssuer},
		"other audience":   {bearer(with(`"portal"`, `"portal2"`)), jwtAudience},
		"other audiences":  {bearer(with(`"portal"`, `["a","b"]`)), jwtAudience},
		"no audience":      {bearer(with(`"aud"`, `"au"`)), jwtAudience},
		"empty audience":   {bearer(with(`"portal"`, `[]`)), jwtAudience},
		"odd audience":     {bearer(with(`"portal"`, `["portal",5]`)), jwtAudience},

		"exempt":            {request("GET", "/masuk/baru", ""), jwtKnown},
		"exempt, below":     {request("GET", "/umum/a.png", ""), jwtKnown},
		"not exempt":        {request("GET", "/masukan", ""), jwtMissing},
		"ambiguous path":    {request("GET", "/umum/..%2fnilai", ""), jwtMissing},
		"ambiguous path, 2": {request("GET", "/umum/..;/nilai", ""), jwtMissing},
		"path in a header":  {request("GET", "/umum/a", "", "X-Original-Url", "/nilai"), jwtMissing},
		"preflight":         {request("OPTIONS", "/nilai", "", "Origin", "https://b.test", "Access-Control-Request-Method", "GET"), jwtKnown},
		"only OPTIONS":      {request("OPTIONS", "/nilai", ""), jwtMissing},
		"certificates":      {request("GET", "/.well-known/acme-challenge/x", ""), jwtKnown},
	} {
		refused, observed := rules.compare(c.r, false)
		if observed != nil {
			t.Errorf("%s: observed %+v", name, observed)
		}
		if c.want == jwtValid || c.want == jwtKnown {
			if refused != nil {
				t.Errorf("%s: refused, %s", name, refused.reason)
			}
			continue
		}
		if refused == nil || refused.status != 401 || refused.threat != "jwt" || refused.reason != jwtTexts[c.want].reason {
			t.Errorf("%s: %+v, want %q", name, refused, jwtTexts[c.want].reason)
		}
	}
	for text, want := range map[string]bool{"AAAA": true, "AA": true, "": false, "A": false, "AB": false, "AAAA=": false, "AA==": false, "AA\nAA": false, "AAAA\r\n": false, "+/AA": false, "-_AA": true} {
		if _, ok := strictBase64(text); ok != want {
			t.Errorf("base64 %q: %v", text, ok)
		}
	}
	if refused, _ := rules.compare(request("GET", "/nilai", ""), true); refused == nil || refused.status != 401 {
		t.Errorf("gRPC without a token: %+v", refused)
	}

	watch, _ := apiRulesFrom(t, textOf(object{"jwt": object{"mode": "monitor", "header": "x-token", "jwks": keysOf("p256")}}))
	for name, c := range map[string]struct {
		headers []string
		want    string
	}{
		"plain": {[]string{"X-Token", good}, ""}, "with Bearer": {[]string{"X-Token", "Bearer " + good}, ""},
		"other header":  {[]string{"Authorization", "Bearer " + good}, "the token is missing"},
		"written twice": {[]string{"X-Token", good, "X_token", "x"}, "more than one token"},
	} {
		refused, observed := watch.compare(request("GET", "/", "", c.headers...), false)
		if refused != nil || (observed != nil) != (c.want != "") || observed != nil && observed.reason != c.want {
			t.Errorf("monitor, %s: %+v %+v, want %q", name, refused, observed, c.want)
		}
	}
}

func TestJWTSettings(t *testing.T) {
	for _, off := range []string{`{}`, `{"jwt":{}}`, `{"jwt":{"mode":"off","jwks":"x"}}`} {
		if a, problems := apiRulesFrom(t, off); a != nil || len(problems) > 0 {
			t.Errorf("%s: %+v %v", off, a, problems)
		}
	}
	key := keysOf("p256")
	for name, c := range map[string]struct {
		jwt  object
		want []string // the start of each message
	}{
		"complete":      {object{"mode": "block", "jwks": key}, nil},
		"mode":          {object{"mode": "on"}, []string{"mode: Unknown value, so tokens are not checked."}},
		"no keys":       {object{"mode": "block"}, []string{"jwks_url: There are no keys, so no token can be checked."}},
		"algorithms":    {object{"mode": "block", "jwks": key, "algorithms": []string{"HS256", "none", "es256"}}, []string{"algorithms[0]: Not possible", "algorithms[1]: Not possible", "algorithms[2]: Not possible", "algorithms: No usable algorithm", "jwks: None of the keys fits"}},
		"other keys":    {object{"mode": "block", "jwks": key, "algorithms": []string{"RS256"}}, []string{"jwks: None of the keys fits the algorithms"}},
		"names":         {object{"mode": "block", "jwks": key, "header": "X Token", "cookie": "a;b", "audience": []string{" "}}, []string{"header: This is no name", "cookie: This is no name", "audience: The list has only empty entries"}},
		"leeway":        {object{"mode": "block", "jwks": key, "leeway": 3600}, []string{"leeway: 3600 is too large, 300 is used."}},
		"every path":    {object{"mode": "block", "jwks": key, "exempt_paths": []string{"/a", "/"}}, []string{"exempt_paths[1]: This is every page"}},
		"path with *":   {object{"mode": "block", "jwks": key, "exempt_paths": []string{"/umum/*"}}, []string{"exempt_paths[0]: The characters * and ?"}},
		"issuer":        {object{"mode": "block", "jwks": key, "issuer": " / "}, []string{"issuer: This is no issuer"}},
		"never there":   {object{"mode": "block", "jwks": key, "header": "Host"}, []string{"header: No token arrives in this header"}},
		"for the proxy": {object{"mode": "block", "jwks": key, "header": "proxy-authorization"}, []string{"header: No token arrives in this header"}},
		"all cookies":   {object{"mode": "block", "jwks": key, "header": "Cookie"}, []string{"header: No token arrives in this header"}},
		"no JSON":       {object{"mode": "block", "jwks": "-----BEGIN PUBLIC KEY-----"}, []string{"jwks: The keys cannot be used: this is no JSON", "jwks_url: There are no keys"}},
		"no address":    {object{"mode": "block", "jwks_url": "login.test/keys"}, []string{"jwks_url: This is no address", "jwks_url: There are no keys"}},
		"with a name":   {object{"mode": "block", "jwks": key, "jwks_url": "https://a:b@login.test/keys"}, []string{"jwks_url: An address with a user name"}},
		"metadata":      {object{"mode": "block", "jwks": key, "jwks_url": "https://169.254.169.254/keys"}, []string{"jwks_url: Keys are not fetched from the machine"}},
		"own machine":   {object{"mode": "block", "jwks": key, "jwks_url": "https://[::ffff:127.0.0.1]/keys"}, []string{"jwks_url: Keys are not fetched from the machine"}},
		"without https": {object{"mode": "block", "jwks_url": "http://10.0.0.5/keys"}, []string{"jwks_url: Without https"}},
	} {
		_, problems := apiRulesFrom(t, textOf(object{"jwt": c.jwt}))
		ok := len(problems) == len(c.want)
		for i := 0; ok && i < len(problems); i++ {
			ok = strings.HasPrefix(problems[i], "api_security.jwt."+c.want[i])
		}
		if !ok {
			t.Errorf("%s: %q, want %q", name, problems, c.want)
		}
	}
}

func TestJWKSKeys(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	rsaKey, p256, ed := testSigners()["rsa"].jwk(), testSigners()["p256"].jwk(), testSigners()["ed"].jwk()
	changed := func(key object, changes ...any) object {
		out := object{}
		for k, v := range key {
			out[k] = v
		}
		for i := 0; i < len(changes); i += 2 {
			if out[changes[i].(string)] = changes[i+1]; changes[i+1] == nil {
				delete(out, changes[i].(string))
			}
		}
		return out
	}
	const broken = "it is badly formed"
	for name, c := range map[string]struct {
		key  any
		want string
	}{
		"RSA": {rsaKey, ""}, "EC": {p256, ""}, "Ed25519": {ed, ""},
		"for signatures": {changed(rsaKey, "use", "sig", "key_ops", []string{"verify"}, "alg", "PS256", "x5c", []string{"x"}), ""},
		"for secrets":    {changed(rsaKey, "use", "enc"), "it is not for signatures"},
		"only to sign":   {changed(rsaKey, "key_ops", []string{"sign"}), "it is not for signatures"},
		"small":          {tokenMaker{"RS256", "s", small}.jwk(), "it has 1024 bits, and 2048 are the least"},
		"huge":           {changed(rsaKey, "n", b64([]byte("\x81"+strings.Repeat("\x01", 2000)))), "it has 16008 bits, and 8192 are the most"},
		"exponent 1":     {changed(rsaKey, "e", "AQ"), broken}, "exponent 2": {changed(rsaKey, "e", "Ag"), broken}, "no exponent": {changed(rsaKey, "e", nil), broken},
		"even modulus": {changed(rsaKey, "n", b64([]byte("\x81"+strings.Repeat("\x02", 255)))), broken},
		"HMAC":         {object{"kty": "oct", "k": "c2VjcmV0", "alg": "HS256"}, "a shared secret (HMAC) is not possible, because who can check tokens could make them as well"},
		"wrong alg":    {changed(p256, "alg", "RS256"), "its algorithm (alg) is not possible"}, "HMAC with RSA": {changed(rsaKey, "alg", "HS256"), "its algorithm (alg) is not possible"},
		"other curve": {changed(p256, "crv", "secp256k1"), "its curve (crv) is not possible"}, "not on the curve": {changed(p256, "x", b64(make([]byte, 32))), broken}, "too long": {changed(p256, "x", b64(make([]byte, 33))), broken},
		"X25519": {changed(ed, "crv", "X25519"), "only Ed25519 is possible for the kind OKP"}, "short": {changed(ed, "x", "AAAA"), broken},
		"new kind": {object{"kty": "AKP"}, "its kind (kty) is not known"}, "a number": {5, "it cannot be read"},
	} {
		keys, problems, err := parseJWKS([]byte(textOf(object{"keys": []any{c.key}})))
		if c.want == "" {
			if len(keys) != 1 || len(problems) > 0 || err != nil {
				t.Errorf("%s: %v %v", name, problems, err)
			}
		} else if len(keys) != 0 || err == nil || !slices.Equal(problems, []string{"Key 1 is not used: " + c.want + "."}) {
			t.Errorf("%s: %q %v, want %q", name, problems, err, c.want)
		}
	}
	keys, problems, err := parseJWKS([]byte(textOf(object{"keys": []any{5, changed(p256, "d", "AAAA"), rsaKey}})))
	if len(keys) != 2 || err != nil || len(problems) != 2 || !strings.HasPrefix(problems[1], "Key 2 holds the private part") {
		t.Errorf("mixed: %d %q %v", len(keys), problems, err)
	}
	if keys, _, err := parseJWKS([]byte(textOf(p256))); len(keys) != 1 || err != nil {
		t.Errorf("a single key: %v", err)
	}
	if _, _, err := parseJWKS([]byte(textOf(object{"keys": slices.Repeat([]any{p256}, 101)}))); err == nil {
		t.Error("101 keys were accepted")
	}
	if _, _, err := parseJWKS([]byte(`{"keys":[]}`)); err == nil {
		t.Error("no keys were accepted")
	}
}

// Providers without names for their keys work as long as there is no doubt.
func TestJWTKeysWithoutNames(t *testing.T) {
	unnamed := func(name string) object { k := testSigners()[name].jwk(); delete(k, "kid"); return k }
	token := testSigners()["rsa"].token(goodClaims())
	for name, c := range map[string]struct {
		keys []object
		want jwtResult
	}{
		"one":             {[]object{unnamed("rsa"), unnamed("p256")}, jwtValid},
		"two":             {[]object{unnamed("rsa"), unnamed("other")}, jwtUnknownKey},
		"one with a name": {[]object{unnamed("rsa"), testSigners()["other"].jwk()}, jwtValid},
		"wrong one":       {[]object{unnamed("other")}, jwtSignature},
	} {
		a, _ := apiRulesFrom(t, textOf(object{"jwt": object{"mode": "block", "jwks": textOf(object{"keys": c.keys})}}))
		if got, _, otherKey := a.jwt.verify(token, nil, time.Now().Unix()); got != c.want || otherKey != (got != jwtValid) {
			t.Errorf("%s: %s, %v", name, jwtTexts[got].label, otherKey)
		}
	}
}

// The README tells owners to paste the keys as well as to name the address. The same key twice is
// still one key.
func TestJWTKeysTwice(t *testing.T) {
	unnamed := func(name string) object { k := testSigners()[name].jwk(); delete(k, "kid"); return k }
	plain := testSigners()["p256"].sign(`{"alg":"ES256"}`, goodClaims())
	named := testSigners()["p256"].token(goodClaims())
	for name, c := range map[string]struct {
		pasted, fetched object
		token           string
		want            jwtResult
	}{
		"token without a name":         {testSigners()["p256"].jwk(), testSigners()["p256"].jwk(), plain, jwtValid},
		"key without a name":           {unnamed("p256"), unnamed("p256"), named, jwtValid},
		"neither has one":              {unnamed("p256"), unnamed("p256"), plain, jwtValid},
		"one of them has one":          {testSigners()["p256"].jwk(), unnamed("p256"), plain, jwtValid},
		"another key, without a name":  {unnamed("rsa"), unnamed("other"), testSigners()["rsa"].sign(`{"alg":"RS256"}`, goodClaims()), jwtUnknownKey},
		"another kind, without a name": {unnamed("rsa"), unnamed("p256"), plain, jwtValid},
	} {
		a, _ := apiRulesFrom(t, textOf(object{"jwt": object{"mode": "block", "jwks": textOf(c.pasted)}}))
		keys, _, err := parseJWKS([]byte(textOf(c.fetched)))
		if err != nil {
			t.Fatal(err)
		}
		if got, _, _ := a.jwt.verify(c.token, &keySet{keys: keys}, time.Now().Unix()); got != c.want {
			t.Errorf("%s: %s, want %s", name, jwtTexts[got].label, jwtTexts[c.want].label)
		}
	}
}

func TestJWTRemembers(t *testing.T) {
	a, _ := apiRulesFrom(t, textOf(object{"jwt": object{"mode": "block", "jwks": keysOf("p256")}}))
	j, token := a.jwt, testSigners()["p256"].token(goodClaims())
	ask := func(token string) jwtResult {
		result, err := j.judge(request("GET", "/", ""), token)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if first, second := ask(token), ask(token); first != jwtValid || second != jwtKnown {
		t.Errorf("%s, %s", jwtTexts[first].label, jwtTexts[second].label)
	}
	last := map[byte]string{'A': "Q"}[token[len(token)-1]] // the last letter has only A, Q, g and w
	bad := token[:len(token)-1] + max(last, "A")
	if first, second := ask(bad), ask(bad); first != jwtSignature || second != jwtSignature {
		t.Errorf("a wrong one: %s, %s", jwtTexts[first].label, jwtTexts[second].label)
	}
	sum := sha256.Sum256([]byte(token))
	until := j.known.by[sum].until
	other := &keySet{}
	if !j.known.has(sum, nil, until-1) || j.known.has(sum, nil, until) || j.known.has(sum, other, until-1) {
		t.Error("it is remembered for too long, or with other keys")
	}
	for i := range jwtRemembered + 500 {
		j.known.add(sha256.Sum256(fmt.Append(nil, i)), nil, until, 0)
	}
	if n := len(j.known.by); n > jwtRemembered {
		t.Errorf("%d tokens are remembered", n)
	}
	for i := range 3000 { // the old ones go first
		j.known.add(sha256.Sum256(fmt.Append(nil, "new", i)), other, until, 0)
	}
	if n := len(j.known.by); n > jwtRemembered || n < 2000 {
		t.Errorf("%d tokens are remembered after new keys", n)
	}
}

func FuzzJWT(f *testing.F) {
	fixed := tokenMaker{"EdDSA", "a", ed25519.NewKeyFromSeed(make([]byte, 32))} // the same in every process
	valid := fixed.token(`{"exp":4102444800,"nbf":5.5,"iss":"x","aud":["portal","b"],"r":{"a":[1,{}]}}`)
	f.Add(valid, keysOf("p256"))
	f.Add(b64([]byte(`{"alg":"none"}`))+"."+b64([]byte(`{"exp":1e9,"aud":[[]]}`))+".", rfcRSAKey)
	f.Add(rfcTokens["RFC 7515 A.4"].token, `{"keys":[`+rfcES512Key+`,{"kty":"oct"},5]}`)
	rules, problems := apiRulesFrom(f, textOf(object{"jwt": object{"mode": "block", "cookie": "t", "audience": []string{"portal"}, "jwks": textOf(object{"keys": []object{fixed.jwk()}})}}))
	if len(problems) > 0 || rules.jwt == nil {
		f.Fatal(problems)
	}
	f.Fuzz(func(t *testing.T, token, keys string) {
		refused, _ := rules.compare(request("GET", "/", "", "Authorization", "Bearer "+token, "Cookie", "t="+token), false)
		if refused == nil && strings.TrimSpace(token) != valid {
			t.Fatalf("accepted: %q", token)
		} else if refused != nil && token == valid {
			t.Fatalf("refused: %s", refused.reason)
		}
		list, _, err := parseJWKS([]byte(keys))
		if (err == nil) != (len(list) > 0) {
			t.Fatalf("%d keys, %v", len(list), err)
		}
		_ = uniqueNames([]byte(keys))
	})
}

// What a request costs: go test -run '^$' -bench JWT -benchmem
func BenchmarkJWT(b *testing.B) {
	for _, name := range []string{"rsa", "p256", "ed"} {
		rules, _ := apiRulesFrom(b, textOf(object{"jwt": object{"mode": "block", "jwks": keysOf("rsa", "p256", "ed")}}))
		r := request("GET", "/nilai", "", "Authorization", "Bearer "+testSigners()[name].token(goodClaims()))
		run := func(prepare func()) func(*testing.B) {
			return func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					prepare()
					if refused, _ := rules.compare(r, false); refused != nil {
						b.Fatal(refused)
					}
				}
			}
		}
		b.Run(testSigners()[name].alg+" first", run(func() { clear(rules.jwt.known.by) }))
		b.Run(testSigners()[name].alg+" again", run(func() {}))
	}
}
