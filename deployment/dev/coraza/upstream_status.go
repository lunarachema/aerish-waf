package main

import (
	"sort"

	"github.com/corazawaf/coraza/v3/experimental"
)

// originHealth lists the state of every origin for the control port.
func (e *engine) originHealth() []originHealth {
	out := []originHealth{}
	rt := e.current.Load()
	if rt == nil {
		return out
	}
	for _, sh := range rt.handlers {
		for _, p := range sitePools(sh.proxy) {
			out = append(out, p.health()...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// close releases what a site handler holds (idle connections, health checks) once a
// newer configuration replaced it. Requests that are still running finish.
func (sh *siteHandler) close() {
	for _, p := range sitePools(sh.proxy) {
		p.close()
	}
	// Coraza keeps compiled patterns in one place for all WAFs until each WAF that used them
	// is closed. A WAF holds on to its own, so a site that shares this one is not affected.
	if c, ok := sh.waf.(experimental.WAFCloser); ok {
		_ = c.Close()
	}
}
