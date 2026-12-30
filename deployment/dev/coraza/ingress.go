package main

// Kubernetes: a second list of sites (INGRESS_SITES_JSON) that the ingress controller
// writes next to the Console's sites.json. Both have the same format; the controller's may
// also hold wildcard names ("*.a.test") and "*", the site for every other name.
//
// A name that a site of the Console has, as domain or alias, never goes to an Ingress:
// whoever may create an Ingress somewhere in the cluster must not be able to take over a
// site an administrator set up. A wildcard is no claim to the single names below it.

import (
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const anyHost = "*"

func wildcardHost(name string) bool {
	return name == anyHost || strings.HasPrefix(name, "*.") && aliasError(name) == nil
}

// ingressSites is the file of the controller. A nil one means that there is no controller.
type ingressSites struct {
	path string

	mu      sync.Mutex
	stamp   fileStamp
	entries []siteEntry // of the last file that could be read
	sha256  string
	err     string
}

func ingressSitesFromEnv() *ingressSites {
	path := strings.TrimSpace(os.Getenv("INGRESS_SITES_JSON"))
	if path == "" {
		return nil
	}
	return &ingressSites{path: path}
}

// refresh reads the file when it changed and reports whether there is something new. A
// damaged file keeps the previous list.
func (g *ingressSites) refresh() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	stamp, err := stampOf(g.path)
	if err == nil && stamp == g.stamp {
		return false
	}
	if os.IsNotExist(err) && g.sha256 == "" {
		return false // the controller has not finished its first round
	}
	var content []byte
	var entries []siteEntry
	if err == nil {
		g.stamp = stamp
		content, entries, err = readSites(g.path)
	}
	if err != nil {
		if g.err != err.Error() {
			g.err = err.Error()
			log.Printf("[aerish-coraza] the sites of the ingress controller could not be read, keeping the previous ones: %v", err)
		}
		return false
	}
	g.err = ""
	sum := fmt.Sprintf("%x", sha256.Sum256(content))
	if sum == g.sha256 {
		return false
	}
	for i := range entries {
		entries[i].ingress = true
	}
	g.entries, g.sha256 = entries, sum
	return true
}

func (g *ingressSites) ready() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sha256 != ""
}

func (g *ingressSites) status() *ingressStatus {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return &ingressStatus{SHA256: g.sha256, Sites: len(g.entries), LastError: g.err}
}

// addTo returns the Console's entries followed by those of the controller.
func (g *ingressSites) addTo(console []siteEntry) []siteEntry {
	if g == nil {
		return console
	}
	names := map[string]bool{}
	for _, entry := range console {
		names[entry.domain()] = true
		for _, alias := range entry.site.Aliases {
			names[hostOnly(alias)] = true
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := append(make([]siteEntry, 0, len(console)+len(g.entries)), console...)
	for _, entry := range g.entries {
		entry.taken = names[entry.domain()]
		out = append(out, entry)
	}
	return out
}

// owns reports whether the controller has a site with exactly this name.
func (g *ingressSites) owns(name string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, entry := range g.entries {
		if entry.domain() == name {
			return true
		}
	}
	return false
}

// names reports whether a site was set up for host, other than the one for every name.
func (rt *router) names(host string) bool {
	sh, missing := rt.lookup(host)
	return sh != nil && sh.domain != anyHost || missing != "" && missing != anyHost
}

// ---- Certificate validation (ACME HTTP-01) ------------------------------------------

// acmeUpstream answers for tokens that are not in the folder: in Kubernetes the Console,
// which orders certificates, has no folder in common with the engines.
const (
	acmeAnswerMax  = 4 << 10
	acmeAnswerTime = 5 * time.Second
)

// acmeHandler looks for a token in the folder, then for a route made for exactly this path
// (that is how cert-manager answers), then at ACME_UPSTREAM.
func (e *engine) acmeHandler() http.Handler {
	webroot := env("ACME_WEBROOT", "/etc/aerish/acme")
	files := newACMEChallengeHandler(webroot)
	upstream := strings.TrimRight(strings.TrimSpace(os.Getenv("ACME_UPSTREAM")), "/")
	client := &http.Client{
		Timeout: acmeAnswerTime, Transport: &http.Transport{MaxIdleConns: 2, IdleConnTimeout: originIdleTime},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := acmeToken(r.URL.Path)
		if !safeToken(token) || r.Method != http.MethodGet && r.Method != http.MethodHead {
			files.ServeHTTP(w, r)
			return
		}
		if _, err := os.Stat(filepath.Join(webroot, acmeChallengePrefix, token)); err == nil {
			files.ServeHTTP(w, r)
			return
		}
		if e.serveACMERoute(w, r) {
			return
		}
		if upstream == "" {
			files.ServeHTTP(w, r)
			return
		}
		res, err := client.Get(upstream + acmeChallengePrefix + token)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, acmeAnswerMax))
		if err != nil || res.StatusCode != http.StatusOK {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Aerish-WAF", "acme-challenge")
		_, _ = w.Write(body)
	})
}

// serveACMERoute serves a request through a route below the challenge path. Like every
// certificate validation it skips the protection of the site, so only a route that names
// the path itself counts, never "/".
func (e *engine) serveACMERoute(w http.ResponseWriter, r *http.Request) bool {
	host := hostOnly(r.Host)
	sh := e.acquireSite(host)
	if sh == nil {
		return false
	}
	defer sh.release()
	rp, ok := sh.proxy.(*routedProxy)
	if !ok {
		return false
	}
	// First everything the choice of a route depends on, with a place that remembers it: the
	// proxy must not choose another route than the one that is judged here.
	q := &reqInfo{id: newRequestID(), start: time.Now(), host: host, page: e.settings.get(), site: sh}
	r = r.WithContext(contextWithReq(r.Context(), q))
	if q.ip, q.secure = e.trusted.visitor(r); q.ip != nil {
		q.ipStr = q.ip.String()
	}
	takeStickyCookie(r.Header)
	cr := rp.find(r)
	if cr == nil || cr.split == nil || !strings.HasPrefix(cr.path.literal, acmeChallengePrefix) {
		return false
	}
	defer catchPanic(w, r)
	e.serveUninspected(e.track(w, r, q), r, q)
	return true
}

// ---- Security log over the control port ------------------------------------------------

// logPartMax is the most one answer of GET /logs/<name> carries.
const logPartMax = 4 << 20

type logListItem struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// serveLogList: the Console has no folder in common with the engines in Kubernetes, so it
// copies the files from here.
func (e *engine) serveLogList(w http.ResponseWriter, _ *http.Request) {
	files := []logListItem{}
	if a := e.events.security; a.enabled() {
		stored, err := a.files.list()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the log folder cannot be read"})
			return
		}
		for _, s := range stored {
			files = append(files, logListItem{s.name, s.size})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": e.events.node, "files": files})
}

// serveLogPart sends the file from byte ?from= on.
func (e *engine) serveLogPart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	from, err := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	if r.URL.Query().Get("from") == "" {
		from, err = 0, nil
	}
	if a := e.events.security; !a.enabled() || !logFileNames.MatchString(name) || err != nil || from < 0 {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filepath.Join(e.events.security.files.dir, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, io.LimitReader(f, logPartMax))
}
