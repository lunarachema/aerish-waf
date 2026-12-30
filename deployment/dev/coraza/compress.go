package main

// compression: what an origin sends unpacked is packed with gzip on its way to the visitor.
// This is the outermost layer around the proxy, so everything that reads or changes an
// answer (dlp.go, client_protection.go) sees plain text. An answer the origin has packed
// itself passes as it is.
//
// BREACH: when an answer holds a secret and also something an attacker can choose, he can
// guess the secret from the size of the packed answer. He needs thousands of requests that
// the browser of the visitor sends for him, with the visitor's cookies, from another site.
//
//   - Scripts, styles, drawings and fonts hold no secrets. They are always packed.
//   - Pages are packed only with compression.html. They often hold a CSRF token and what
//     was searched for.
//   - Data (JSON, XML, text) can hold the same, but the size of such answers is why owners
//     switch this on. So the attack is made impossible instead: data stays unpacked when
//     another site may have caused the request (sentByOthers). A Set-Cookie changes nothing
//     about that, because headers are not packed together with the body.

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

type compressionCfg struct {
	Enabled bool `json:"enabled"`
	HTML    bool `json:"html"` // pages too, see BREACH above
}

// compression is what a site packs; nil = nothing.
type compression struct{ html bool }

func compileCompression(c compressionCfg) *compression {
	if !c.Enabled {
		return nil
	}
	return &compression{html: c.HTML}
}

const (
	// worthPacking: a smaller answer fits into one packet of the network anyway.
	worthPacking = 1400
	// packLevel: of 542 KB of scripts and styles level 1 leaves 40.4% at 71 MB/s, level 4
	// 36.5% at 45 MB/s, level 5 35.9% at 37 MB/s, level 6 35.8% at 36 MB/s. JSON takes twice
	// as long with level 5 as with 4.
	packLevel = 4
	// packerMemory is what one gzip writer takes. A visitor who reads slowly keeps his.
	packerMemory = 800 << 10
)

// ---- What is packed ------------------------------------------------------------------

type packKind int

const (
	packNever  packKind = iota
	packStatic          // the same for every visitor
	packData
	packPage
)

func packKindOf(contentType string) packKind {
	t, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	switch t = strings.TrimSpace(t); t {
	case "text/html", "application/xhtml+xml":
		return packPage
	case "text/event-stream": // every event has to arrive at once
		return packNever
	case "text/css", "text/javascript", "application/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript",
		"image/svg+xml", "application/wasm", "application/manifest+json", "image/x-icon", "image/vnd.microsoft.icon",
		// The other formats of fonts, woff and woff2, are packed already.
		"font/ttf", "font/otf", "font/sfnt", "font/collection", "application/x-font-ttf", "application/x-font-truetype",
		"application/x-font-otf", "application/x-font-opentype", "application/font-sfnt", "application/vnd.ms-fontobject":
		return packStatic
	case "application/json", "application/xml", "application/x-ndjson", "application/ndjson", "application/csv":
		return packData
	}
	// Calls that pack their messages themselves.
	if strings.HasPrefix(t, "application/grpc") || strings.HasPrefix(t, "application/connect+") {
		return packNever
	}
	if strings.HasPrefix(t, "text/") || strings.HasSuffix(t, "+json") || strings.HasSuffix(t, "+xml") {
		return packData
	}
	return packNever
}

// packable reports whether an answer with these headers gets smaller and may be packed. Who
// asks does not matter here, so that caches between us and the visitor hear the same Vary
// for everybody.
func (c *compression) packable(status int, h http.Header) bool {
	switch status {
	case http.StatusOK, http.StatusNonAuthoritativeInfo, http.StatusNotFound, http.StatusGone:
	default:
		return false
	}
	kind := packKindOf(h.Get("Content-Type"))
	if kind == packNever || kind == packPage && !c.html || h.Get("Content-Range") != "" || !plainAnswer(h) {
		return false
	}
	if n, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err == nil && n < worthPacking {
		return false
	}
	return !strings.Contains(strings.ToLower(strings.Join(h["Cache-Control"], ",")), "no-transform")
}

func plainAnswer(h http.Header) bool {
	encoding := strings.TrimSpace(strings.Join(h["Content-Encoding"], ","))
	return encoding == "" || strings.EqualFold(encoding, "identity")
}

// packsFor reports whether this visitor gets it packed. A client that asks for a range puts
// pieces together itself.
func (c *compression) packsFor(r *http.Request, kind packKind) bool {
	if r.Method == http.MethodHead || len(r.Header["Range"]) > 0 || !acceptsGzip(r) {
		return false
	}
	switch kind {
	case packData:
		return !sentByOthers(r)
	case packPage:
		// Only a visit can be packed, not what another site loads silently and often.
		return r.Header.Get("Sec-Fetch-Site") != "cross-site" || r.Header.Get("Sec-Fetch-Dest") == "document"
	}
	return true
}

// sentByOthers reports whether a page of another site may have made the browser send r in
// the name of the visitor. Without cookies or a password that the browser adds by itself
// the answer is no secret. Browsers say where a request comes from since 2023; before
// that, or when a program sends cookies without saying it, the answer is yes.
func sentByOthers(r *http.Request) bool {
	password := r.Header.Get("Authorization")
	const token = "bearer " // a script has to add that, and those of other sites do not know it
	addedByBrowser := password != "" && !(len(password) > len(token) && strings.EqualFold(password[:len(token)], token))
	if r.Header.Get("Cookie") == "" && !addedByBrowser && (r.TLS == nil || len(r.TLS.PeerCertificates) == 0) {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "same-site", "none":
		return false
	case "cross-site":
		return true
	}
	for _, name := range []string{"Origin", "Referer"} {
		if v := r.Header.Get(name); v != "" {
			u, err := url.Parse(v)
			return err != nil || hostOnly(u.Host) != hostOnly(r.Host)
		}
	}
	return true
}

// ---- Headers -------------------------------------------------------------------------

// tagMark is added to the tag of an answer that we packed. The packed answer is not the same
// byte for byte, so its tag has to be weak, but the application only knows its own tag: many
// compare it as text, and If-Match with a weak tag never matches. So the visitor's tag is
// translated back (originTags).
const tagMark = "-wgz"

// packHeaders changes the headers of an answer that is going to be packed.
func packHeaders(h http.Header) {
	h.Set("Content-Encoding", "gzip")
	addVary(h, "Accept-Encoding")
	markTag(h)
	// These speak of the bytes as the origin sent them. A piece of those does not fit to what
	// the visitor has.
	for _, name := range []string{"Content-Length", "Accept-Ranges", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest"} {
		h.Del(name)
	}
}

func markTag(h http.Header) {
	if tag := h.Get("Etag"); len(tag) > 1 && tag[0] == '"' && tag[len(tag)-1] == '"' {
		h.Set("Etag", "W/"+tag[:len(tag)-1]+tagMark+`"`)
	}
}

// originTags turns our tags in a list back into those of the origin. A tag may hold a comma,
// but no quotation mark.
func originTags(list string) string {
	const end = tagMark + `"`
	if !strings.Contains(list, end) {
		return list
	}
	var out strings.Builder
	for {
		before, after, found := strings.Cut(list, end)
		if !found {
			return out.String() + list
		}
		if open := strings.LastIndexByte(before, '"'); open >= 2 && before[open-2:open] == "W/" {
			out.WriteString(before[:open-2] + before[open:] + `"`)
		} else {
			out.WriteString(before + end)
		}
		list = after
	}
}

// withOriginTags returns r with the tags the origin knows. marked says that the visitor has a
// packed answer. If-Range stays: a weak tag must not match there, so he gets all of it.
func withOriginTags(r *http.Request) (out *http.Request, marked bool) {
	out = r
	for _, name := range []string{"If-None-Match", "If-Match"} {
		for i, list := range r.Header[name] {
			tags := originTags(list)
			if tags == list {
				continue
			}
			if !marked {
				marked, out = true, r.Clone(r.Context())
				out.Body = r.Body
			}
			out.Header[name][i] = tags
		}
	}
	return out, marked
}

// ---- One answer ----------------------------------------------------------------------

// answers packs what next answers.
func (c *compression) answers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := reqFrom(r.Context()); r.Header.Get("Upgrade") != "" || q != nil && q.grpc {
			next.ServeHTTP(w, r)
			return
		}
		out, marked := withOriginTags(r)
		p := &packWriter{ResponseWriter: w, rules: c, r: r, marked: marked}
		defer p.release() // also when the answer broke off: then it must not look complete
		next.ServeHTTP(p, out)
		p.close()
	})
}

type packWriter struct {
	http.ResponseWriter
	rules  *compression
	r      *http.Request
	marked bool // the visitor has a packed answer and asks whether it is still right
	status int

	packer  *packer // nil = the answer passes as it is
	length  int64   // of the plain answer, as the origin says; -1 = unknown
	in, out int64
	waiting bool // the packer holds something back
}

func (p *packWriter) WriteHeader(code int) {
	if p.status != 0 {
		return
	}
	if code < 200 && code != http.StatusSwitchingProtocols {
		p.ResponseWriter.WriteHeader(code)
		return
	}
	p.status = code
	h := p.Header()
	q := reqFrom(p.r.Context())
	switch {
	case q != nil && q.ownPage:
	case code == http.StatusNotModified && p.marked:
		markTag(h) // as with the answer he has
		addVary(h, "Accept-Encoding")
	case p.rules.packable(code, h):
		addVary(h, "Accept-Encoding")
		if !p.rules.packsFor(p.r, packKindOf(h.Get("Content-Type"))) {
			break
		}
		if p.packer = takePacker(packedTo{p}); p.packer == nil {
			break
		}
		p.length = -1
		if n, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err == nil {
			p.length = n
		}
		packHeaders(h)
	}
	p.ResponseWriter.WriteHeader(code)
}

// packedTo is the visitor's side of the packer.
type packedTo struct{ *packWriter }

func (p packedTo) Write(b []byte) (int, error) {
	n, err := p.ResponseWriter.Write(b)
	p.out += int64(n)
	return n, err
}

func (p *packWriter) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.WriteHeader(http.StatusOK) // without a type it passes as it is, and net/http finds one
	}
	if p.packer == nil {
		return p.ResponseWriter.Write(b)
	}
	n, err := p.packer.Write(b)
	p.in += int64(n)
	p.waiting = p.waiting || n > 0
	return n, err
}

func (p *packWriter) Flush() { _ = p.FlushError() }

// FlushError sends what there is at once: pages that are built up slowly stay that way.
func (p *packWriter) FlushError() error {
	if p.status == 0 {
		p.WriteHeader(http.StatusOK)
	}
	if p.waiting {
		p.waiting = false
		if err := p.packer.Flush(); err != nil {
			return err
		}
	}
	return http.NewResponseController(p.ResponseWriter).Flush()
}

func (p *packWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// close ends a complete answer.
func (p *packWriter) close() {
	if p.packer == nil {
		return
	}
	if p.length >= 0 && p.in != p.length {
		panic(http.ErrAbortHandler) // net/http would have noticed by the Content-Length
	}
	_ = p.packer.Close() // an error means that the visitor is gone
}

func (p *packWriter) release() {
	if p.packer == nil {
		return
	}
	givePacker(p.packer)
	p.packer = nil
	packedBytes.count(p.in, p.out)
}

// ---- The writers ---------------------------------------------------------------------

// packersUsed limits the memory for packing. When all are in use an answer goes out plain,
// which is always right.
var packersUsed atomic.Int64

// packersMost is a 32nd of the memory limit.
var packersMost = sync.OnceValue(func() int64 { return packersFor(memoryLimit()) })

func packersFor(limit int64) int64 {
	if limit <= 0 {
		return 128
	}
	return min(max(limit/32/packerMemory, 8), 256)
}

// packer is a gzip writer that lets go of the visitor without a Reset, which clears 640 KB.
type packer struct {
	*gzip.Writer
	to io.Writer
}

type packerOut struct{ *packer }

func (o packerOut) Write(b []byte) (int, error) { return o.to.Write(b) }

var quickPackers = sync.Pool{New: func() any {
	k := &packer{}
	k.Writer, _ = gzip.NewWriterLevel(packerOut{k}, packLevel)
	return k
}}

// takePacker returns nil when too many are in use. givePacker has to follow.
func takePacker(to io.Writer) *packer {
	if packersUsed.Add(1) > packersMost() {
		packersUsed.Add(-1)
		return nil
	}
	k := quickPackers.Get().(*packer)
	k.to = to
	k.Reset(packerOut{k})
	return k
}

func givePacker(k *packer) {
	k.to = io.Discard
	quickPackers.Put(k)
	packersUsed.Add(-1)
}

// packedBytes counts answers before and after packing.
var packedBytes packCount

type packCount struct{ in, out atomic.Int64 }

func (c *packCount) count(in, out int64) {
	c.in.Add(in)
	c.out.Add(out)
}

func (c *packCount) writeMetrics(m *metricWriter) {
	m.metric("compressed_bytes_total", "counter", "Bodies of answers that the engine packed: in = before, out = as they were sent.")
	m.add(float64(c.in.Load()), "kind", "in")
	m.add(float64(c.out.Load()), "kind", "out")
}
