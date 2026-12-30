package main

// JSON shapes of the control port's answers that several files fill in.

// statusReport is GET /status.
type statusReport struct {
	Engine      string         `json:"engine"` // always "coraza"
	Version     string         `json:"version"`
	Node        string         `json:"node"`
	StartedAt   string         `json:"started_at"` // RFC 3339
	Draining    bool           `json:"draining"`
	CRSVersion  string         `json:"crs_version"`
	Config      configStatus   `json:"config"`
	Origins     []originHealth `json:"origins"`
	SecurityLog sinkStatus     `json:"security_log"`
	ClickHouse  sinkStatus     `json:"clickhouse"`
	GeoIP       geoStatus      `json:"geoip"`
	// SharedLimits is about RATE_LIMIT_REDIS_URL; missing without it.
	SharedLimits *sharedLimitsStatus `json:"shared_limits,omitempty"`
}

type configStatus struct {
	LoadedAt   string      `json:"loaded_at"` // RFC 3339; empty before the first load
	SHA256     string      `json:"sha256"`    // of the exact sites.json content in use
	Sites      int         `json:"sites"`     // sites being served
	LastError  string      `json:"last_error"`
	SiteErrors []siteError `json:"site_errors"`
	// Warnings are about settings of these sites that do nothing as they are written, the first
	// 200 of WarningsTotal.
	Warnings      []verdictWarning `json:"warnings"`
	WarningsTotal int              `json:"warnings_total"`
	// EngineOverride is the mode that ENGINE_OVERRIDE forces on every site, whatever its own says:
	// On, DetectionOnly or Off. EngineOverrideUnknown is a word there that is none of them.
	EngineOverride        string `json:"engine_override,omitempty"`
	EngineOverrideUnknown string `json:"engine_override_unknown,omitempty"`
	// VirtualPatches is about aerish-vpatch.conf (vpatch.go).
	VirtualPatches patchStatus `json:"virtual_patches"`
	// LastGoodError: LAST_GOOD_FILE could not be read or written, so a restart may lose a site.
	LastGoodError string `json:"last_good_error,omitempty"`
	// Ingress is about the sites of the ingress controller; missing without one.
	Ingress *ingressStatus `json:"ingress,omitempty"`
}

type ingressStatus struct {
	SHA256    string `json:"sha256"` // of the exact file content in use; empty before the first load
	Sites     int    `json:"sites"`  // in the file, served or not
	LastError string `json:"last_error"`
}

// siteError is a site, or one alias of it, that is not served as configured.
type siteError struct {
	Domain string `json:"domain"`
	Error  string `json:"error"`
	// Serving says what visitors get: "none", "last_good" (the settings before this
	// change), or "current" (the settings are in use, only the named alias is not).
	Serving string `json:"serving"`
	Ingress bool   `json:"ingress,omitempty"` // the site comes from the ingress controller
}

type geoStatus struct {
	Enabled bool `json:"enabled"` // country data is loaded
	IPv6    bool `json:"ipv6"`    // also for IPv6 addresses
}

// originHealth is the state of one origin server of one site.
type originHealth struct {
	Domain    string `json:"domain"`
	Origin    string `json:"origin"`
	Healthy   bool   `json:"healthy"`
	Backup    bool   `json:"backup"`
	Since     string `json:"since"`      // RFC 3339, when the state last changed
	LastError string `json:"last_error"` // why it is down; empty while healthy
	// Cause is the kind of it: unreachable, silent, errors or check (origin_health.go).
	Cause string `json:"cause,omitempty"`

	outs [downCauses]int64
}

// sinkStatus is the state of one place events are written to.
type sinkStatus struct {
	Enabled   bool   `json:"enabled"`
	Queued    int    `json:"queued"`
	Dropped   int64  `json:"dropped"` // since start
	LastError string `json:"last_error"`
}
