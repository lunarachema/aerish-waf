package main

// The self-test of a site: the Console sends harmless copies of attacks and normal
// requests to the data port, and learns what the site's inspection would do with them.
// Nothing reaches the origin, no counter moves and no event is written.

import (
	"io"
	"net/http"
	"strings"
)

const (
	selftestPrefix = "/__aerish-selftest/"
	selftestHeader = "X-Aerish-Selftest"
)

type selftestAnswer struct {
	Action  string `json:"action"` // allowed | blocked | detected
	Status  int    `json:"status"` // what a visitor would get
	RuleID  string `json:"rule_id"`
	Threat  string `json:"threat"`
	Matched string `json:"matched"` // rule ids and names of variables
}

func (e *engine) serveSelftest(w http.ResponseWriter, r *http.Request, q *reqInfo) {
	r = r.Clone(r.Context())
	r.Header.Del(selftestHeader)
	// The rules see the path behind the prefix, as a visitor would send it.
	r.URL.Path = "/" + strings.TrimPrefix(r.URL.Path, selftestPrefix)
	r.URL.RawPath = strings.Replace(r.URL.RawPath, strings.TrimSuffix(selftestPrefix, "/"), "", 1)
	r.RequestURI = r.URL.RequestURI()
	res := q.site.inspect(http.HandlerFunc(selftestOrigin), &discardWriter{header: http.Header{}}, r, q.id)
	writeJSON(w, http.StatusOK, selftestAnswer{Action: res.Action, Status: res.Status, RuleID: res.RuleID, Threat: res.Threat, Matched: res.MatchedVars})
}

func selftestOrigin(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "ok")
}

// discardWriter takes the answer the visitor would have got.
type discardWriter struct{ header http.Header }

func (d *discardWriter) Header() http.Header         { return d.header }
func (d *discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (d *discardWriter) WriteHeader(int)             {}
