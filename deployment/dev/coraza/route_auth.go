package main

// routes[].auth: who may open a route. Comes after the attack inspection, so the service
// that checks a sign-in is protected as well.
//
// Settings that cannot work close the route instead of being an error of the site: after
// an error the engine keeps the settings from before, and those may have had no sign-in.

import (
	"net/http"
)

type routeAuth struct {
	Basic    *basicAuth    `json:"basic"`
	External *externalAuth `json:"external"`
	// Any: one of the two is enough; otherwise both are needed.
	Any bool `json:"any"`
	// Closed: nobody gets in, because what the check needs is missing. The reason is for the log.
	Closed string `json:"closed"`
}

type basicAuth struct {
	Realm string `json:"realm"`
	Users []struct {
		Name string `json:"name"`
		Hash string `json:"hash"` // bcrypt, {SHA}, {SSHA}, $apr1$, $1$, $5$, $6$
	} `json:"users"`
}

type externalAuth struct {
	URL string `json:"url"` // asked for every request; 2xx = in, 401 and 403 = out
	// Signin: where a browser goes after a 401. $scheme, $host, $http_host, $request_uri and
	// $escaped_request_uri are filled in.
	Signin string `json:"signin"`
	// SigninParam gets the address the visitor wanted, unless Signin holds it already.
	SigninParam     string   `json:"signin_param"`     // missing = rd
	Method          string   `json:"method"`           // missing = GET
	RequestHeaders  []string `json:"request_headers"`  // of the visitor, sent to URL; empty = all
	ResponseHeaders []string `json:"response_headers"` // of its answer, sent to the application
	AlwaysSetCookie bool     `json:"always_set_cookie"`
	Timeout         int      `json:"timeout"` // seconds; 0 = 5
	TLSVerify       *bool    `json:"tls_verify"`
}

type compiledAuth struct {
	closed   string // not empty = nobody
	basic    *compiledBasic
	external *compiledExternal
	any      bool              // only with both
	broken   *compiledExternal // with "any": a service that cannot be asked
}

var (
	signInNeeded = pageKind{"sign_in_needed",
		pageText{"Perlu masuk", "Anda harus masuk untuk membuka halaman ini.", "Muat ulang halaman ini, lalu masuk."},
		pageText{"Sign-in needed", "You have to sign in to open this page.", "Reload this page and sign in."}}
	noAccess = pageKind{"no_access",
		pageText{"Tidak ada akses", "Akun Anda tidak boleh membuka halaman ini.", "Masuk dengan akun lain, atau minta akses kepada pengelola situs."},
		pageText{"No access", "Your account may not open this page.", "Sign in with another account, or ask the site owner for access."}}
)

// compile returns nil when there is no check.
func (a *routeAuth) compile() (*compiledAuth, error) {
	if a == nil {
		return nil, nil
	}
	c, notes := a.build()
	for _, note := range notes {
		logSeldom("a route with a sign-in: " + note)
	}
	return c, nil
}

// warnings lists what does not work as written, for the validation.
func (a *routeAuth) warnings() []string {
	if a == nil {
		return nil
	}
	_, notes := a.build()
	return notes
}

func (a *routeAuth) build() (c *compiledAuth, notes []string) {
	closed := func(why string) (*compiledAuth, []string) {
		return &compiledAuth{closed: why}, append(notes, "it is closed for everybody: "+why)
	}
	switch {
	case a.Closed != "":
		return closed(a.Closed)
	case a.Basic == nil && a.External == nil:
		return closed("a sign-in is asked for, but not which one")
	}
	c = &compiledAuth{}
	problem := ""
	if a.Basic != nil {
		var note string
		if c.basic, note, problem = a.Basic.compile(); note != "" {
			notes = append(notes, note)
		}
	}
	if a.External != nil {
		var err error
		if c.external, err = a.External.compile(); err != nil {
			problem = "the sign-in service: " + err.Error()
			c.broken = a.External.identityOnly()
		}
	}
	// With "any" one that works is enough; the other one just never lets anybody in.
	if problem != "" && (!a.Any || c.basic == nil && c.external == nil) {
		return closed(problem)
	}
	if problem != "" {
		notes = append(notes, "only one of the two ways to sign in works: "+problem)
	}
	c.any = c.basic != nil && c.external != nil && a.Any
	return c, notes
}

// check lets a visitor in (true, with the request for the application) or answers.
func (a *compiledAuth) check(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if a.closed != "" {
		authLog(r, "a route is closed: "+a.closed)
		writeGatewayError(w, r, http.StatusServiceUnavailable)
		return r, false
	}
	if len(r.Header["Authorization"]) > 1 {
		// We would check one of them, and the application might believe another one.
		writeGatewayError(w, r, http.StatusBadRequest)
		return r, false
	}
	byPassword, challenge := signInNo, ""
	if a.basic != nil {
		byPassword = a.basic.check(r)
		switch {
		case byPassword != signInYes && !a.any:
			a.basic.refuse(w, r, byPassword)
			return r, false
		case byPassword == signInYes && a.external == nil && a.broken != nil:
			return a.broken.admit(r, nil), true
		case byPassword == signInYes && a.external == nil:
			return r, true
		case byPassword == signInYes && a.any:
			return a.external.admit(r, nil), true
		}
		if a.any {
			challenge = a.basic.challenge
		}
	}
	answer := a.external.ask(r)
	switch {
	case answer.status == http.StatusOK:
		for _, v := range answer.header["Set-Cookie"] {
			w.Header().Add("Set-Cookie", v)
		}
		return a.external.admit(r, answer.header), true
	case byPassword == signInBusy:
		a.basic.refuse(w, r, byPassword)
	default:
		a.external.refuse(w, r, answer, challenge)
	}
	return r, false
}

func (c *compiledBasic) refuse(w http.ResponseWriter, r *http.Request, why signInResult) {
	if why == signInBusy {
		w.Header().Set("Retry-After", "5")
		writeGatewayError(w, r, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("WWW-Authenticate", c.challenge)
	writePageKind(w, r, http.StatusUnauthorized, signInNeeded)
}
