package main

// The paths under /__aerish/ that visitors' browsers use, and the script of the "dynamic
// protection": it looks for signs of an automated browser and puts an invisible field into
// forms that only bots fill in. What it finds is recorded and blocks nobody, because a
// determined attacker can fake all of it.
//
// The engine answers everything itself. No public request ever reaches the Console.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const aerishDataPlanePrefix = "/__aerish/"

type dynamicProtectionCfg struct {
	Enabled bool `json:"enabled"`
}

func dataPlaneEndpointsEnabled(sh *siteHandler) bool {
	return sh.challenge || sh.dynamicProtection || sh.policy.custom.asksBrowser()
}

// dataPlaneGate is what counts from gate for the paths below. An address that gets no page
// gets nothing here either, and a flood of them uses up the limit of the site. The owner's
// rules about requests are left out: one against POST would make the browser check unsolvable.
func (e *engine) dataPlaneGate(r *http.Request, q *reqInfo) *refusal {
	trusted := q.site.policy.trusts(q.ip)
	if no := e.addressRefusal(q, trusted); no != nil {
		return no
	}
	if no := q.site.policy.checkAddress(q.ip); no != nil || trusted {
		return no
	}
	return q.site.rateLimit.check(r, q.ip)
}

// serveDataPlane answers exactly the paths below; everything else is 404.
func (e *engine) serveDataPlane(w http.ResponseWriter, r *http.Request, q *reqInfo) {
	status, found := http.StatusNotFound, ""
	switch r.URL.Path {
	case "/__aerish/challenge":
		e.check.servePage(w, r, q, true)
		status = http.StatusOK
	case "/__aerish/challenge/solve":
		status = e.check.serveSolve(w, r, q)
	case "/__aerish/cdp.js":
		status = e.check.serveScript(w, q)
	case "/__aerish/cdp/report":
		found, status = automationSigns(r), http.StatusNoContent
		w.WriteHeader(status)
	case "/__aerish/cdp/verify":
		found, status = e.check.filledTrap(r, q), http.StatusNoContent
		w.WriteHeader(status)
	default:
		writePage(w, r, status)
	}
	if found != "" {
		e.record(r, q, "detected", "client_protection", "info", status, found)
		return
	}
	e.record(r, q, "allowed", "client_protection", "info", status, "")
}

// trapField derives the name of the invisible field from the token, so that a bot cannot
// know it beforehand and nothing has to be stored.
func trapField(token string) string {
	names := []string{"contact_url", "company_note", "address_extra", "phone_alt", "email_confirm"}
	sum := sha256.Sum256([]byte(token))
	return names[int(sum[0])%len(names)] + "_" + hex.EncodeToString(sum[1:4])
}

func (b *browserCheck) serveScript(w http.ResponseWriter, q *reqInfo) int {
	token := b.issue("form", q, 12*time.Hour) // a form may stay open for long
	cfg := jsonLine(map[string]string{"token": token, "field": trapField(token)})
	body := "(function(C){" + automationScript + "})(" + strings.TrimSpace(string(cfg)) + ");\n"
	h := w.Header()
	h.Set("Content-Type", "application/javascript; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = io.WriteString(w, body)
	return http.StatusOK
}

func readReport(r *http.Request, into any) bool {
	return r.Method == http.MethodPost && json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(into) == nil
}

// automationSigns returns what the script found, "" when the browser looks normal. Only
// known names are taken over: the visitor can send anything.
func automationSigns(r *http.Request) string {
	var in struct {
		Signs []string `json:"signs"`
	}
	if !readReport(r, &in) {
		return ""
	}
	known := map[string]bool{"webdriver": true, "headless": true, "phantom": true, "selenium": true, "no_screen": true}
	var signs []string
	for _, s := range in.Signs {
		if known[s] {
			signs = append(signs, s)
			known[s] = false
		}
	}
	if len(signs) == 0 {
		return ""
	}
	return "automated browser: " + strings.Join(signs, ", ")
}

func (b *browserCheck) filledTrap(r *http.Request, q *reqInfo) string {
	var in struct {
		Token  string `json:"token"`
		Filled bool   `json:"filled"`
	}
	if readReport(r, &in) && in.Filled && b.valid("form", q, in.Token) && b.useOnce(in.Token) {
		return "an invisible form field was filled in"
	}
	return ""
}

// automationScript must never disturb the page: every part may fail silently, and forms
// are sent as they are.
const automationScript = `'use strict';
if(window.__aerishCDP)return;window.__aerishCDP=1;
function send(path,data){try{var b=JSON.stringify(data);
if(navigator.sendBeacon)navigator.sendBeacon(path,new Blob([b],{type:'application/json'}));
else{var x=new XMLHttpRequest();x.open('POST',path);x.setRequestHeader('Content-Type','application/json');x.send(b)}}catch(e){}}
var signs=[],ua=String(navigator.userAgent||'');
function sign(name,test){try{if(test())signs.push(name)}catch(e){}}
sign('webdriver',function(){return navigator.webdriver===true});
sign('headless',function(){return /HeadlessChrome|jsdom/i.test(ua)});
sign('phantom',function(){return window._phantom||window.callPhantom||window.__nightmare||/PhantomJS/i.test(ua)});
sign('selenium',function(){if(window.domAutomation||window.__selenium_unwrapped||window.__webdriver_evaluate||window.__driver_evaluate)return true;
return Object.getOwnPropertyNames(document).concat(Object.getOwnPropertyNames(window)).some(function(k){return /^\$?cdc_/.test(k)})});
sign('no_screen',function(){return screen.width===0||screen.height===0});
if(signs.length)send('/__aerish/cdp/report',{signs:signs});
function trap(form){var i=document.createElement('input');i.type='text';i.name=C.field;i.tabIndex=-1;
i.setAttribute('autocomplete','off');i.setAttribute('aria-hidden','true');
i.style.cssText='position:absolute!important;left:-9999px!important;width:1px!important;height:1px!important;opacity:0!important;pointer-events:none!important';
form.appendChild(i);
form.addEventListener('submit',function(){if(i.value)send('/__aerish/cdp/verify',{token:C.token,filled:true})})}
function traps(){try{Array.prototype.forEach.call(document.forms,trap)}catch(e){}}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',traps);else traps();`

// ---- Putting the script into pages ---------------------------------------------------

// maxScriptSearch is how much of a page is held back while looking for </head>.
const maxScriptSearch = 256 << 10

var scriptTag = []byte(`<script src="/__aerish/cdp.js" defer></script>`)

// cdpInjector adds the script to HTML pages. A compressed page cannot be changed, so the
// origin is asked for an uncompressed answer when it can be a page, and only then: without
// compression scripts and styles are three to four times as large.
func cdpInjector(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead || r.Header.Get("Upgrade") != "" {
			next.ServeHTTP(w, r)
			return
		}
		out := r
		if asksForPage(r) {
			out = r.Clone(r.Context())
			out.Body = r.Body
			out.Header.Set("Accept-Encoding", "")
		}
		iw := &scriptWriter{ResponseWriter: w}
		next.ServeHTTP(iw, out)
		iw.finish()
	})
}

// asksForPage reports whether the answer may be a page that a browser shows. A page that a
// service worker or a script fetches in its place comes with the destination "empty" and
// still asks for text/html.
func asksForPage(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "document", "iframe", "frame":
		return true
	case "", "empty":
		accept := r.Header.Values("Accept")
		return len(accept) == 0 || strings.Contains(strings.ToLower(strings.Join(accept, ",")), "text/html")
	}
	return false
}

type scriptWriter struct {
	http.ResponseWriter
	status  int
	held    []byte
	through bool // nothing more to do: the rest goes straight on
}

func (s *scriptWriter) WriteHeader(code int) {
	if s.status != 0 || code < 200 && code != http.StatusSwitchingProtocols {
		if s.status == 0 {
			s.ResponseWriter.WriteHeader(code)
		}
		return
	}
	s.status = code
	h := s.Header()
	html := strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("Content-Type"))), "text/html")
	if encoding := h.Get("Content-Encoding"); code < 200 || code == http.StatusNoContent || code == http.StatusPartialContent ||
		code == http.StatusNotModified || !html || encoding != "" && encoding != "identity" {
		s.release()
	}
}

func (s *scriptWriter) release() {
	s.through = true
	s.ResponseWriter.WriteHeader(s.status)
	if len(s.held) > 0 {
		_, _ = s.ResponseWriter.Write(s.held)
		s.held = nil
	}
}

func (s *scriptWriter) Write(p []byte) (int, error) {
	if s.status == 0 {
		if s.Header().Get("Content-Type") == "" {
			s.Header().Set("Content-Type", http.DetectContentType(p))
		}
		s.WriteHeader(http.StatusOK)
	}
	if s.through {
		return s.ResponseWriter.Write(p)
	}
	from := max(0, len(s.held)-len("</head>"))
	s.held = append(s.held, p...)
	if i := indexHeadEnd(s.held[from:]); i >= 0 {
		s.insert(from + i)
	} else if len(s.held) > maxScriptSearch {
		s.release()
	}
	return len(p), nil
}

func (s *scriptWriter) insert(at int) {
	if !bytes.Contains(s.held, scriptTag) {
		page := make([]byte, 0, len(s.held)+len(scriptTag))
		page = append(append(append(page, s.held[:at]...), scriptTag...), s.held[at:]...)
		s.held = page
		h := s.Header()
		if n, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err == nil {
			h.Set("Content-Length", strconv.FormatInt(n+int64(len(scriptTag)), 10))
		}
		h.Del("ETag") // of the page without the script
	}
	s.release()
}

func indexHeadEnd(b []byte) int { return bytes.Index(bytes.ToLower(b), []byte("</head>")) }

// Flush is held back together with the beginning of the page.
func (s *scriptWriter) Flush() {
	if s.through {
		_ = http.NewResponseController(s.ResponseWriter).Flush()
	}
}

func (s *scriptWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	s.through = true
	return http.NewResponseController(s.ResponseWriter).Hijack()
}

func (s *scriptWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *scriptWriter) finish() {
	if !s.through && s.status != 0 {
		s.release()
	}
}
