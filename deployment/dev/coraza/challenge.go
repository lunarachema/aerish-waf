package main

// The browser check: a page with a small computation that a browser finishes in about a
// second. Whoever solves it gets a cookie for half an hour. It stops simple bots and
// makes floods expensive; it is no proof of a human.
//
// Tickets and cookies are signed, so the engine stores nothing about visitors. They are
// bound to the site and the address and are useless elsewhere.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	clearanceCookie = "__aerish_clg"
	clearanceTime   = 30 * time.Minute
	ticketTime      = 3 * time.Minute

	// Several small puzzles instead of a large one: the same work, but the time varies
	// less. Together about 130,000 hashes, a second on a cheap phone.
	puzzles    = 4
	puzzleBits = 15

	mostUsedTickets = 100000
)

type challengeCfg struct {
	Enabled bool `json:"enabled"`
}

type browserCheck struct {
	settings *settingsStore
	random   [32]byte // signs when there is no control key
	now      func() time.Time
	robots   *robotCheck

	mu    sync.Mutex
	used  map[string]time.Time // solved tickets until they expire
	swept time.Time            // when the expired ones were last looked for
}

func newBrowserCheck(settings *settingsStore) *browserCheck {
	b := &browserCheck{settings: settings, now: time.Now, robots: newRobotCheck(net.DefaultResolver), used: map[string]time.Time{}}
	_, _ = rand.Read(b.random[:]) // never fails
	return b
}

// sign binds a token to its purpose, the site and the visitor. All replicas share the
// control key, so a cookie from one is good for the others.
func (b *browserCheck) sign(purpose string, q *reqInfo, content string) string {
	key := b.random[:]
	if secret := b.settings.get().ControlKey; secret != "" {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte("aerish browser check"))
		key = m.Sum(nil)
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.Join([]string{purpose, q.site.domain, addressKey(q.ip), content}, "\n")))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// issue returns "<expiry>.<random>.<signature>".
func (b *browserCheck) issue(purpose string, q *reqInfo, valid time.Duration) string {
	var nonce [12]byte
	_, _ = rand.Read(nonce[:])
	content := strconv.FormatInt(b.now().Add(valid).Unix(), 36) + "." + base64.RawURLEncoding.EncodeToString(nonce[:])
	return content + "." + b.sign(purpose, q, content)
}

func (b *browserCheck) valid(purpose string, q *reqInfo, token string) bool {
	i := strings.LastIndexByte(token, '.')
	if i < 0 || len(token) > 200 || !sameSecret(token[i+1:], b.sign(purpose, q, token[:i])) {
		return false
	}
	expiry, _, _ := strings.Cut(token, ".")
	unix, err := strconv.ParseInt(expiry, 36, 64)
	return err == nil && b.now().Unix() < unix
}

func (b *browserCheck) cleared(r *http.Request, q *reqInfo) bool {
	for _, token := range cookieValues(r, func(name string) bool { return name == clearanceCookie }) {
		if b.valid("clearance", q, token) {
			return true
		}
	}
	return false
}

// checkFree are paths that machines ask for and that must work without a browser.
var checkFree = map[string]bool{"/healthz": true, "/health": true, "/robots.txt": true, "/sitemap.xml": true, "/favicon.ico": true}

// pass reports whether the request may go on. If not, it was answered: with the page when
// a person is looking, else with JSON and 403, because a program cannot solve a page.
func (b *browserCheck) pass(w http.ResponseWriter, r *http.Request, q *reqInfo) (ok bool, status int) {
	if p, clear := unambiguousPath(r); clear && (checkFree[p] || strings.HasPrefix(p, "/.well-known/")) && path.Clean(p) == p {
		return true, 0
	}
	if b.cleared(r, q) || b.robots.verified(r, q.ip) {
		return true, 0
	}
	if !opensPage(r) {
		w.Header().Set("X-Aerish-Challenge", "1")
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "browser_check_required", "reference": q.id,
			"message": "Buka situs ini di browser terlebih dahulu, lalu coba lagi. / Open this site in a browser first, then try again.",
		})
		return false, http.StatusForbidden
	}
	b.servePage(w, r, q, false)
	return false, http.StatusOK
}

// opensPage reports whether a person will see the answer.
func opensPage(r *http.Request) bool {
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		return false
	}
	return !wantsJSON(r) && strings.Contains(strings.ToLower(strings.Join(r.Header.Values("Accept"), ",")), "text/html")
}

// serveSolve checks a solution: POST {"ticket":"...","nonces":[1,2,3,4]}.
func (b *browserCheck) serveSolve(w http.ResponseWriter, r *http.Request, q *reqInfo) int {
	var in struct {
		Ticket string  `json:"ticket"`
		Nonces []int64 `json:"nonces"`
	}
	err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	if r.Method != http.MethodPost || err != nil || !b.solved(q, in.Ticket, in.Nonces) {
		writeJSON(w, http.StatusForbidden, map[string]bool{"ok": false})
		return http.StatusForbidden
	}
	http.SetCookie(w, &http.Cookie{
		Name: clearanceCookie, Value: b.issue("clearance", q, clearanceTime), Path: "/",
		MaxAge: int(clearanceTime.Seconds()), HttpOnly: true, Secure: q.secure, SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	return http.StatusOK
}

func (b *browserCheck) solved(q *reqInfo, ticket string, nonces []int64) bool {
	if len(nonces) != puzzles || !b.valid("ticket", q, ticket) {
		return false
	}
	for i, nonce := range nonces {
		sum := sha256.Sum256([]byte(ticket + ":" + strconv.Itoa(i) + ":" + strconv.FormatInt(nonce, 10)))
		if (uint32(sum[0])<<24|uint32(sum[1])<<16|uint32(sum[2])<<8|uint32(sum[3]))>>(32-puzzleBits) != 0 {
			return false
		}
	}
	return b.useOnce(ticket)
}

// useOnce refuses a ticket that was used before, so one solution is worth one cookie. In a
// flood that fills the memory for them it lets a ticket pass a second time: that gives the
// same address its cookie again, while a refusal would shut every honest visitor out.
func (b *browserCheck) useOnce(ticket string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if _, again := b.used[ticket]; again {
		return false
	}
	if len(b.used) >= mostUsedTickets && now.Sub(b.swept) >= time.Second { // it takes a while, and everybody waits
		b.swept = now
		for t, until := range b.used {
			if !until.After(now) {
				delete(b.used, t)
			}
		}
	}
	if len(b.used) < mostUsedTickets {
		b.used[ticket] = now.Add(ticketTime)
	}
	return true
}

// ---- Search engines ----------------------------------------------------------------

// robotDomains are the names that the crawlers' addresses must resolve to.
var robotDomains = map[string][]string{
	"googlebot":   {".googlebot.com", ".google.com"},
	"bingbot":     {".search.msn.com"},
	"applebot":    {".applebot.apple.com"},
	"yandex":      {".yandex.ru", ".yandex.net", ".yandex.com"},
	"baiduspider": {".baidu.com", ".baidu.jp"},
	"duckduckbot": {".duckduckgo.com"},
	"petalbot":    {".petalsearch.com", ".aspiegel.com"},
	"seznambot":   {".seznam.cz"},
}

type dnsResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// robotCheck finds out through DNS whether a crawler is who it says.
type robotCheck struct {
	dns     dnsResolver
	lookups chan struct{} // bounds how many visitors wait for DNS at once
	mu      sync.Mutex
	known   map[string]robotAnswer // by crawler and address
}

type robotAnswer struct {
	genuine bool
	until   time.Time
}

func newRobotCheck(dns dnsResolver) *robotCheck {
	return &robotCheck{dns: dns, lookups: make(chan struct{}, 16), known: map[string]robotAnswer{}}
}

func (c *robotCheck) verified(r *http.Request, ip net.IP) bool {
	agent := strings.ToLower(r.Header.Get("User-Agent"))
	for name, domains := range robotDomains {
		if ip != nil && strings.Contains(agent, name) {
			return c.lookup(name+" "+ip.String(), ip, domains)
		}
	}
	return false
}

func (c *robotCheck) lookup(key string, ip net.IP, domains []string) bool {
	c.mu.Lock()
	answer, known := c.known[key]
	c.mu.Unlock()
	if known && time.Now().Before(answer.until) {
		return answer.genuine
	}
	select {
	case c.lookups <- struct{}{}:
		defer func() { <-c.lookups }()
	default:
		return false // a flood that claims to be a crawler
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	genuine, certain := c.resolves(ctx, ip, domains)
	keep := time.Minute
	if certain {
		keep = 6 * time.Hour
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.known) >= 10000 {
		clear(c.known)
	}
	c.known[key] = robotAnswer{genuine, time.Now().Add(keep)}
	return genuine
}

// resolves: address to name to the same address. Anyone can claim a name for his address,
// only the owner of the name can confirm it.
func (c *robotCheck) resolves(ctx context.Context, ip net.IP, domains []string) (genuine, certain bool) {
	names, err := c.dns.LookupAddr(ctx, ip.String())
	if err != nil {
		return false, false
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		for _, domain := range domains {
			if !strings.HasSuffix(name, domain) {
				continue
			}
			addrs, err := c.dns.LookupHost(ctx, name)
			if err != nil {
				return false, false
			}
			for _, a := range addrs {
				if ip.Equal(net.ParseIP(a)) {
					return true, true
				}
			}
		}
	}
	return false, true
}

// ---- The page ------------------------------------------------------------------------

type checkText struct{ Title, Message, Working, NoScript, NoCookies, Failed, Again, Resend string }

var checkTexts = map[string]checkText{
	"id": {
		Title:     "Memeriksa browser Anda",
		Message:   "Situs ini memeriksa browser secara otomatis sebelum dibuka. Anda tidak perlu melakukan apa pun.",
		Working:   "Sebentar...",
		NoScript:  "Pemeriksaan ini memerlukan JavaScript. Aktifkan JavaScript di browser Anda, lalu muat ulang halaman.",
		NoCookies: "Pemeriksaan ini memerlukan cookie. Izinkan cookie untuk situs ini, lalu muat ulang halaman.",
		Failed:    "Pemeriksaan tidak berhasil. Coba lagi. Jika tetap gagal, hubungi pengelola situs dan sebutkan nomor referensi di bawah.",
		Again:     "Coba lagi",
		Resend:    "Browser Anda sudah diperiksa. Tekan tombol ini untuk mengirim data Anda. Jika browser bertanya, pilih kirim ulang.",
	},
	"en": {
		Title:     "Checking your browser",
		Message:   "This site checks your browser automatically before it opens. You do not need to do anything.",
		Working:   "One moment...",
		NoScript:  "This check needs JavaScript. Switch JavaScript on in your browser, then reload the page.",
		NoCookies: "This check needs cookies. Allow cookies for this site, then reload the page.",
		Failed:    "The check did not succeed. Try again. If it still fails, contact the site owner and mention the reference number below.",
		Again:     "Try again",
		Resend:    "Your browser was checked. Press this button to send your data. If the browser asks, choose to send it again.",
	},
}

// servePage answers in place of the page that was asked for. Reloading then opens it.
// A form that was sent is not lost: the browser itself sends it again on a reload.
func (b *browserCheck) servePage(w http.ResponseWriter, r *http.Request, q *reqInfo, direct bool) {
	lang := pageLanguage(r, q.page.BlockPage.Language)
	text := checkTexts[lang]
	q.ownPage = true
	h := w.Header()
	h.Set("X-Aerish-Challenge", "1")
	h.Set("X-Aerish-Request-Id", q.id)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Language", lang)
	h.Add("Vary", "Accept, Accept-Language")
	h.Set("Content-Security-Policy", pageCSP)
	next := "reload"
	if direct {
		next = "home"
	} else if r.Method == http.MethodPost {
		next = "resend"
	}
	sendPage(w, r, http.StatusOK, "text/html; charset=utf-8", checkPageHTML(lang, text, q.id, b.issue("ticket", q, ticketTime), next))
}

func checkPageHTML(lang string, text checkText, reference, ticket, next string) string {
	cfg := jsonLine(map[string]any{"ticket": ticket, "puzzles": puzzles, "bits": puzzleBits, "next": next, "text": text}) // "<" is escaped
	label := "Reference number"
	if lang == "id" {
		label = "Nomor referensi"
	}
	return pageHead(lang, text.Title, http.StatusOK) +
		"<h1>" + text.Title + "</h1>\n<p id=\"msg\">" + text.Message + "</p>\n<p id=\"state\" role=\"status\"></p>\n" +
		"<noscript><p><strong>" + text.NoScript + "</strong></p></noscript>\n" +
		"<p><button id=\"go\" type=\"button\" style=\"margin:0;padding:8px 16px;font-size:16px\" hidden></button></p>\n" +
		"<dl><dt>" + label + "</dt><dd><code>" + reference + "</code></dd></dl>\n" + pageFoot(lang) + "\n<script>var C=" + strings.TrimSpace(string(cfg)) + ";" + checkScript + "</script>\n</body></html>\n"
}

// checkScript uses only old JavaScript and brings its own SHA-256, because browsers offer
// theirs on HTTPS pages only. It works in short slices, so the page stays responsive. At
// most three automatic attempts in two minutes: then something else is wrong and
// reloading forever would not help.
const checkScript = `(function(){
var T=C.text,state=document.getElementById('state'),msg=document.getElementById('msg'),go=document.getElementById('go');
function button(label,fn){go.textContent=label;go.hidden=false;go.onclick=fn}
function stop(m){msg.textContent=m;state.textContent='';button(T.Again,function(){location.reload()})}
document.cookie='__aerish_test=1; path=/; SameSite=Lax';
if(document.cookie.indexOf('__aerish_test=1')<0){stop(T.NoCookies);return}
document.cookie='__aerish_test=; path=/; max-age=0';
try{var now=Date.now(),old=JSON.parse(sessionStorage.getItem('__aerish_tries')||'[]').filter(function(t){return now-t<120000});
if(old.length>=3){sessionStorage.removeItem('__aerish_tries');stop(T.Failed);return}
old.push(now);sessionStorage.setItem('__aerish_tries',JSON.stringify(old))}catch(e){}
state.textContent=T.Working;
var K=[],P=2,n=0;
function frac(x){return (x-Math.floor(x))*4294967296|0}
var H0=[];
while(n<64){var prime=true;for(var d=2;d*d<=P;d++)if(P%d===0){prime=false;break}
if(prime){if(n<8)H0[n]=frac(Math.pow(P,1/2));K[n]=frac(Math.pow(P,1/3));n++}P++}
var W=new Array(64);
function block(h,m,o){var i,a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],k=h[7];
for(i=0;i<64;i++){if(i<16)W[i]=m[o+i]|0;else{var x=W[i-15],y=W[i-2];
W[i]=((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+W[i-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+W[i-16]|0}
var t=k+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+(e&f^~e&g)+K[i]+W[i]|0,
u=((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+(a&b^a&c^b&c)|0;
k=g;g=f;f=e;e=d+t|0;d=c;c=b;b=a;a=t+u|0}
h[0]=h[0]+a|0;h[1]=h[1]+b|0;h[2]=h[2]+c|0;h[3]=h[3]+d|0;h[4]=h[4]+e|0;h[5]=h[5]+f|0;h[6]=h[6]+g|0;h[7]=h[7]+k|0}
function words(s,total){var len=s.length,count=(len+9+63>>6)*16,m=[],i;for(i=0;i<count;i++)m[i]=0;
for(i=0;i<len;i++)m[i>>2]|=s.charCodeAt(i)<<(24-(i&3)*8);m[len>>2]|=128<<(24-(len&3)*8);m[count-1]=total*8;return m}
var found=[],nonce=0,prefix,mid,rest;
function begin(){prefix=C.ticket+':'+found.length+':';var full=prefix.length-prefix.length%64;mid=H0.slice();
var m=words(prefix.slice(0,full),0);for(var o=0;o<full/4;o+=16)block(mid,m,o);rest=prefix.slice(full);nonce=0}
function works(v){var s=rest+v,h=mid.slice(),m=words(s,prefix.length+String(v).length);for(var o=0;o<m.length;o+=16)block(h,m,o);return h[0]>>>(32-C.bits)===0}
function send(){var x=new XMLHttpRequest();x.open('POST','/__aerish/challenge/solve');x.setRequestHeader('Content-Type','application/json');
x.onload=function(){if(x.status!==200){stop(T.Failed);return}
if(C.next==='resend'){msg.textContent=T.Resend;state.textContent='';button('OK',function(){location.reload()})}
else if(C.next==='home')location.replace('/');else location.reload()};
x.onerror=function(){stop(T.Failed)};x.send(JSON.stringify({ticket:C.ticket,nonces:found}))}
function slice(){var end=Date.now()+40;
do{for(var i=0;i<200;i++,nonce++)if(works(nonce)){found.push(nonce);if(found.length===C.puzzles){send();return}begin();break}}while(Date.now()<end);
setTimeout(slice,0)}
begin();setTimeout(slice,0)})()`
