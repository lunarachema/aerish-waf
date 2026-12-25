package main

// GET /status: what this engine is doing right now.

import (
	"io/fs"
	"regexp"
	"sync"
	"time"

	"aerish.com/coraza-waf/crs"
)

// version is set at build time (-ldflags "-X main.version=1.4.0") or with AERISH_VERSION.
var version = "dev"

func engineVersion() string { return env("AERISH_VERSION", version) }

var crsVersionLine = regexp.MustCompile(`OWASP CRS ver\.(\d+\.\d+\.\d+)`)

// crsVersion reads the version from the embedded rules, so it cannot be wrong.
var crsVersion = sync.OnceValue(func() string {
	b, err := fs.ReadFile(crs.FS, "@crs-setup.conf.example")
	if m := crsVersionLine.FindSubmatch(b); err == nil && m != nil {
		return string(m[1])
	}
	return "unknown"
})

func (e *engine) status() statusReport {
	rt := e.current.Load()
	s := statusReport{
		Engine: "coraza", Version: engineVersion(), Node: e.events.node,
		StartedAt: e.startedAt.UTC().Format(time.RFC3339), Draining: e.draining.Load(), CRSVersion: crsVersion(),
		Config: configStatus{
			SHA256: rt.sha256, Sites: rt.count, LastError: *e.loadError.Load(), SiteErrors: rt.problems,
			Ingress: e.ingress.status(),
		},
		Origins: e.originHealth(),
		GeoIP:   geoStatus{Enabled: e.lists.countries.loaded(), IPv6: e.lists.countries.loaded6()},
	}
	if rt.loaded {
		s.Config.LoadedAt = rt.loadedAt.UTC().Format(time.RFC3339)
	}
	s.SecurityLog, s.ClickHouse = e.sinks()
	return s
}
