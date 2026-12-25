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
}

type configStatus struct {
	LoadedAt   string      `json:"loaded_at"` // RFC 3339; empty before the first load
	SHA256     string      `json:"sha256"`    // of the exact sites.json content in use
	Sites      int         `json:"sites"`     // sites being served
	LastError  string      `json:"last_error"`
	SiteErrors []siteError `json:"site_errors"`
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
}

// sinkStatus is the state of one place events are written to.
type sinkStatus struct {
	Enabled   bool   `json:"enabled"`
	Queued    int    `json:"queued"`
	Dropped   int64  `json:"dropped"` // since start
	LastError string `json:"last_error"`
}
