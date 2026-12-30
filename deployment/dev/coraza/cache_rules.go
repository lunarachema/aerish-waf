package main

// What cache.go may keep, and which requests get the same answer. When in doubt an answer
// is not kept: that costs a question to the origin, the opposite shows a visitor something
// that was meant for another.
//
// The cookies of a visitor go to the origin and do not count here. Everybody who has used a
// site sends some, and an origin that answers by them must not call the answer public.

import (
	"hash/maphash"
	"net/http"
	"net/textproto"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxKept is the largest answer that is kept.
const maxKept = 1 << 20

// ---- The question ------------------------------------------------------------------------

// judge decides by what the visitor sent.
func (c *siteCache) judge(r *http.Request) cacheAsk {
	if !c.lists(r.URL.Path) {
		return cacheUnlisted
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodHead, http.MethodOptions, http.MethodTrace:
		return cachePast
	default:
		return cacheChange
	}
	if _, clear := unambiguousPath(r); !clear {
		return cachePast
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 || r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return cachePast
	}
	for name := range r.Header {
		if !harmless(name) {
			return cachePast
		}
	}
	if hasDirective(r.Header["Cache-Control"], "no-store") {
		return cachePast
	}
	return cacheLook
}

func (c *siteCache) lists(path string) bool {
	for i := range c.paths {
		if c.paths[i].matches(path) {
			return true
		}
	}
	return false
}

// harmlessHeaders: what browsers and proxies in front of us send with an ordinary visit.
// Some are part of the key (wants). Anything else could make an application answer
// differently, X-Original-URL or X-HTTP-Method-Override for example. Whoever sends such a
// header gets his own answer, and it is not kept. The same goes for Authorization and Range.
var harmlessHeaders = func() map[string]bool {
	names := map[string]bool{}
	for _, name := range []string{
		"Accept", "Accept-Encoding", "Accept-Language", "Cache-Control", "Connection", "Cookie", "Dnt", "If-Modified-Since",
		"If-None-Match", "Keep-Alive", "Origin", "Pragma", "Priority", "Proxy-Connection", "Purpose", "Referer", "Save-Data", "Te",
		"Upgrade-Insecure-Requests", "User-Agent", "Via",
		"Traceparent", "Tracestate", "X-Amzn-Trace-Id", "X-Cloud-Trace-Context",
		"Cdn-Loop", "Cf-Connecting-Ip", "Cf-Connecting-Ipv6", "Cf-Ipcountry", "Cf-Ray", "Cf-Visitor", "Cf-Warp-Tag-Id",
	} {
		names[textproto.CanonicalMIMEHeaderKey(name)] = true
	}
	return names
}()

func harmless(name string) bool {
	return harmlessHeaders[name] || strings.HasPrefix(name, "Sec-Fetch-") || strings.HasPrefix(name, "Sec-Ch-") ||
		name == "Sec-Gpc" || name == "Sec-Purpose" || onlyFromWAF(name) // the origin gets our own instead
}

// cacheQuestion says which answer a request needs.
type cacheQuestion struct {
	key       string // everything the origin sees that may change the answer
	place     string // the address as the visitor sees it; a POST or DELETE there is about all its answers
	hash      uint64
	encodings string // what the origin may pack with
	bound     string // the origin that the visitor stays with (sticky.go)
	query     bool
	path      string // as the visitor sees it
}

// keySeed: nobody can choose addresses with the same hash.
var keySeed = maphash.MakeSeed()

// maxCacheKey: longer addresses are not worth it.
const maxCacheKey = 4 << 10

// wants is false when the question can only be answered by the origin. req is what the
// origin gets, so a route may have changed the path. No part can hold a line break; net/http
// sees to that.
func (k *cachedOrigins) wants(req *http.Request, q *reqInfo) (w cacheQuestion, ok bool) {
	if _, clear := unambiguousPath(req); !clear {
		return w, false
	}
	h := req.Header
	w = cacheQuestion{place: q.cacheAddress, encodings: "identity", bound: k.origins.boundName(q),
		query: req.URL.RawQuery != "", path: q.cachePath}
	if acceptsEncoding(h, "gzip", false) {
		if w.encodings = "gzip"; acceptsEncoding(h, "br", false) {
			w.encodings = "gzip, br"
		}
	}
	parts := []string{w.place, k.name, req.Host, req.URL.RequestURI(), h.Get("X-Forwarded-Host"), h.Get("X-Forwarded-Proto"), w.encodings, w.bound}
	of := func(name string) { parts = append(parts, strings.Join(h[name], ",")) }
	of("Origin") // Access-Control-Allow-Origin may repeat it
	of("Save-Data")
	of("Cf-Ipcountry")
	of("Cf-Visitor")
	if ext := extension(w.path); promisedTypes[ext] != nil && !readNames[ext] {
		// Every browser sends different lists for the same picture. What counts is this.
		accept := strings.Join(h["Accept"], ",")
		parts = append(parts, strconv.FormatBool(strings.Contains(accept, "image/avif")), strconv.FormatBool(strings.Contains(accept, "image/webp")))
	} else {
		for _, name := range []string{"Accept", "Accept-Language", "Sec-Ch-Ua-Mobile", "Purpose", "Sec-Purpose", "Dnt", "Sec-Gpc"} {
			of(name)
		}
	}
	// Width, pixel ratio, dark or light: browsers send these only to an application that has
	// asked for them. What starts with Sec-Ch-Ua says the same as User-Agent.
	fixed := len(parts)
	for name, values := range h {
		if strings.HasPrefix(name, "Sec-Ch-") && !strings.HasPrefix(name, "Sec-Ch-Ua") {
			parts = append(parts, name+": "+strings.Join(values, ","))
		}
	}
	slices.Sort(parts[fixed:])
	w.key = strings.Join(parts, "\n")
	w.hash = maphash.String(keySeed, w.key)
	return w, len(w.key) <= maxCacheKey
}

func conditional(h http.Header) bool {
	return len(h["If-None-Match"]) > 0 || len(h["If-Modified-Since"]) > 0
}

// notModified reports whether the visitor has the answer with the headers h already.
func notModified(asked, h http.Header) bool {
	if tags := asked["If-None-Match"]; len(tags) > 0 {
		own := strings.TrimPrefix(h.Get("Etag"), "W/")
		for _, tag := range strings.Split(strings.Join(tags, ","), ",") {
			if tag = strings.TrimSpace(tag); tag == "*" || own != "" && strings.TrimPrefix(tag, "W/") == own {
				return true
			}
		}
		return false // If-Modified-Since does not count then
	}
	since, err := http.ParseTime(asked.Get("If-Modified-Since"))
	if err != nil {
		return false
	}
	changed, err := http.ParseTime(h.Get("Last-Modified"))
	return err == nil && !changed.After(since)
}

// ---- The answer --------------------------------------------------------------------------

// freshness says how old an answer is and how old it may get.
type freshness struct {
	age   time.Duration // when it was complete, counted from the question
	life  time.Duration
	stale time.Duration // how long after that it stands in for an origin that fails
}

// keeps reports whether res may be shown to others as well. took is the time since the question
// was sent.
func (w cacheQuestion) keeps(res *http.Response, stale, took time.Duration) (f freshness, ok bool) {
	h := res.Header
	// Missing pages and redirects come back as soon as somebody repairs them, and are cheap.
	if res.StatusCode != http.StatusOK || res.ContentLength > maxKept || len(res.Trailer) > 0 || len(h["Set-Cookie"]) > 0 {
		return f, false
	}
	// Without a length and without chunks only the end of the connection ends the answer, and
	// that also happens when the origin breaks down.
	if res.ProtoMajor < 2 && res.ContentLength < 0 && len(res.TransferEncoding) == 0 {
		return f, false
	}
	for _, name := range strings.Split(strings.Join(h["Vary"], ","), ",") {
		if name = strings.TrimSpace(name); name != "" && !strings.EqualFold(name, "Accept-Encoding") {
			return f, false
		}
	}
	if encoding := strings.TrimSpace(strings.Join(h["Content-Encoding"], ",")); encoding != "" && !hasItem(w.encodings, encoding) {
		return f, false // he did not ask for that
	}
	kind, _ := mediaType(h.Get("Content-Type"))
	if kind == "" || kind == "text/event-stream" || !fitsExtension(w.path, kind) {
		return f, false
	}
	if rareImages[kind] && !strings.HasPrefix(kind[len("image/"):], extension(w.path)) {
		return f, false // the origin has chosen it for this browser
	}
	if hasDirective(h["Pragma"], "no-cache") || hasDirective(h["Cdn-Cache-Control"], "no-store", "no-cache", "private") ||
		hasDirective(h["Surrogate-Control"], "no-store", "no-cache", "private") {
		return f, false
	}
	life, mayBeStale, ok := lifetime(h["Cache-Control"], stale)
	if !ok {
		return f, false
	}
	age := time.Duration(0)
	for _, text := range h["Age"] { // of a cache behind us
		age = max(age, seconds(text, mostLife))
	}
	f = freshness{age: age, life: life, stale: mayBeStale}
	return f, age+took < life
}

// mostLife: whoever says more means "for ever".
const mostLife = 366 * 24 * time.Hour

// lifetime reads Cache-Control. ok is false when a shared cache may not keep the answer.
func lifetime(lines []string, stale time.Duration) (life, mayBeStale time.Duration, ok bool) {
	const missing = time.Duration(-1)
	public, revalidate := false, false
	forAll, forShared, onError := missing, missing, missing
	least := func(d *time.Duration, value string, wrong time.Duration) {
		if n := seconds(value, wrong); *d == missing || n < *d {
			*d = n
		}
	}
	for _, item := range strings.Split(strings.Join(lines, ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(item), "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "private", "no-store", "no-cache": // also no-cache="Set-Cookie"
			return 0, 0, false
		case "public":
			public = true
		case "max-age":
			least(&forAll, value, 0)
		case "s-maxage":
			least(&forShared, value, 0)
		case "stale-if-error":
			least(&onError, value, 0)
		case "must-revalidate", "proxy-revalidate":
			revalidate = true
		}
	}
	switch {
	case forShared != missing:
		// RFC 9111 5.2.2.10: this includes proxy-revalidate, unless the answer itself says
		// what is right when the origin fails.
		life, revalidate = forShared, revalidate || onError == missing
	case public && forAll != missing:
		life = forAll
	}
	if onError != missing {
		stale = min(stale, onError)
	}
	if revalidate {
		stale = 0
	}
	return life, stale, life > 0
}

// seconds reads a number of Cache-Control or Age; wrong is the answer to anything else.
func seconds(text string, wrong time.Duration) time.Duration {
	text = strings.Trim(strings.TrimSpace(text), `"`)
	if text == "" || strings.Trim(text, "0123456789") != "" {
		return wrong
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n > int64(mostLife/time.Second) {
		return mostLife
	}
	return time.Duration(n) * time.Second
}

func hasDirective(lines []string, names ...string) bool {
	for _, item := range strings.Split(strings.Join(lines, ","), ",") {
		item, _, _ = strings.Cut(item, "=")
		for _, name := range names {
			if strings.EqualFold(strings.TrimSpace(item), name) {
				return true
			}
		}
	}
	return false
}

func hasItem(list, item string) bool {
	for _, x := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(x), item) {
			return true
		}
	}
	return false
}

// ---- Names and what they hold -------------------------------------------------------------

// promisedTypes: "/account/x.css" shows the account page in many applications. An attacker sends
// that link to a visitor, and would then read the page from the cache. So what a name
// promises has to be what the answer is. An entry that ends in "/" is a beginning.
var promisedTypes = func() map[string][]string {
	script := []string{"text/javascript", "application/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript"}
	font := []string{"font/", "application/font-woff", "application/font-woff2", "application/font-sfnt", "application/x-font-ttf",
		"application/x-font-truetype", "application/x-font-otf", "application/x-font-opentype", "application/x-font-woff", "application/vnd.ms-fontobject"}
	data := []string{"application/json", "application/manifest+json", "application/ld+json", "application/geo+json"}
	types := map[string][]string{
		"css": {"text/css"}, "svg": {"image/svg+xml"}, "wasm": {"application/wasm"}, "pdf": {"application/pdf"},
		"txt": {"text/plain"}, "xml": {"application/xml", "text/xml", "application/rss+xml", "application/atom+xml"},
		"html": {"text/html"}, "htm": {"text/html"}, "webmanifest": data, "json": data, "map": data, "geojson": data,
	}
	for names, kinds := range map[string][]string{
		"js mjs cjs": script, "woff woff2 ttf otf eot": font, "png jpg jpeg gif webp avif ico bmp cur apng jxl": {"image/"},
		"mp3 ogg oga wav m4a aac flac opus": {"audio/"}, "mp4 webm ogv m4v mov": {"video/"},
	} {
		for _, name := range strings.Fields(names) {
			types[name] = kinds
		}
	}
	return types
}()

// rareImages: only some browsers show these, and an origin may send them for "x.jpg" to those
// that ask for them. wants looks only for avif and webp, which nearly all can show.
var rareImages = map[string]bool{"image/jxl": true, "image/heic": true, "image/heif": true, "image/heic-sequence": true, "image/heif-sequence": true,
	"image/jp2": true, "image/jpx": true, "image/jxr": true, "image/vnd.ms-photo": true}

// readNames: people read these, so there may be one for every language.
var readNames = map[string]bool{"html": true, "htm": true, "json": true, "geojson": true, "webmanifest": true, "xml": true, "txt": true, "pdf": true}

// extension of the last part of a path; "." = there is a dot, but no name after it.
func extension(p string) string {
	ext := path.Ext(strings.TrimRight(p, "/"))
	if len(ext) > 1 {
		ext = ext[1:]
	}
	return strings.ToLower(ext)
}

func fitsExtension(p, kind string) bool {
	ext := extension(p)
	types, known := promisedTypes[ext]
	switch {
	case ext == "":
		return true
	case !known:
		return answerKind(kind) == "" // no page and no data, whatever the name means
	case kind == "application/octet-stream":
		return true // an origin that does not know the type
	}
	for _, t := range types {
		if kind == t || strings.HasSuffix(t, "/") && strings.HasPrefix(kind, t) {
			return true
		}
	}
	return false
}
