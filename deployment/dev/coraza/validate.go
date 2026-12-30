package main

// Checking a configuration without using it. The Console asks over the control port
// (POST /validate) before it saves; `coraza-waf --validate [file] [--json]` prints the
// same verdict on the command line. Both compile the sites exactly as a reload does, so
// "valid" means "will be served".

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

type verdict struct {
	OK       bool             `json:"ok"`
	Sites    int              `json:"sites"`
	Errors   []verdictError   `json:"errors"`   // these sites or aliases would not be served
	Warnings []verdictWarning `json:"warnings"` // served, but something in them does nothing
}

type verdictError struct {
	Domain string `json:"domain"` // empty: the file as a whole
	Error  string `json:"error"`
}

type verdictWarning struct {
	Domain  string `json:"domain"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

// validate checks a candidate against the running engine. Only sites that differ from
// the running ones are compiled, and a reload that follows reuses the result.
func (e *engine) validate(content []byte) verdict {
	return validateSites(content, e.builder, e.current.Load(), warningContext{geoLoaded: e.lists.countries.loaded(), certs: e.certs, ingress: e.ingress})
}

func validateSites(content []byte, builder *routerBuilder, prev *router, wc warningContext) verdict {
	v := verdict{Errors: []verdictError{}, Warnings: []verdictWarning{}}
	entries, err := decodeSites(content)
	if err != nil {
		v.Errors = append(v.Errors, verdictError{Error: "sites.json cannot be read: " + err.Error()})
		return v
	}
	rt := builder.build(prev, entries)
	defer rt.releaseUnless(prev)
	v.Sites = len(entries)
	for _, p := range rt.problems {
		v.Errors = append(v.Errors, verdictError{p.Domain, p.Error})
	}
	for _, entry := range entries {
		if entry.err == nil {
			for _, w := range append(entryWarnings(entry), contextWarnings(entry.site, wc)...) {
				v.Warnings = append(v.Warnings, verdictWarning{entry.domain(), w.Field, w.Message})
			}
		}
	}
	v.OK = len(v.Errors) == 0
	return v
}

// warningContext is what a warning may depend on besides the site itself.
type warningContext struct {
	geoLoaded bool
	certs     *certStore
	ingress   *ingressSites
}

// entryWarnings lists settings that are accepted but silently do not do what they say, as far
// as the file alone tells.
func entryWarnings(entry siteEntry) []gateWarning {
	var out []gateWarning
	known := gateWarnings(entry.site)
	unknownKeys(entry.raw, func(field, message string) {
		// The parts of a condition are reported with what follows from them (customrules.go).
		if !slices.ContainsFunc(known, func(w gateWarning) bool { return w.Field == field }) {
			out = append(out, gateWarning{field, message})
		}
	})
	return append(out, known...)
}

// mostStatusWarnings is how many /status lists; the Console asks for it every few seconds.
const mostStatusWarnings = 200

// warningsOf returns the warnings about a loaded configuration and how many there are.
func warningsOf(entries []siteEntry) (list []verdictWarning, total int) {
	list = []verdictWarning{}
	for _, entry := range entries {
		if entry.err != nil || entry.taken {
			continue
		}
		for _, w := range entryWarnings(entry) {
			if total++; len(list) < mostStatusWarnings {
				list = append(list, verdictWarning{entry.domain(), w.Field, w.Message})
			}
		}
	}
	return list, total
}

// contextWarnings are those that depend on the engine besides the site.
func contextWarnings(s site, wc warningContext) []gateWarning {
	var out []gateWarning
	add := func(field, message string) { out = append(out, gateWarning{field, message}) }
	if s.GeoBlock.active() && !wc.geoLoaded {
		add("geo_block", "The country rule does nothing: the engine has no country data.")
	}
	if rule := slices.IndexFunc(s.CustomRules, customRule.usesCountry); rule >= 0 && !wc.geoLoaded {
		add(fmt.Sprintf("custom_rules[%d]", rule), "Rules about the country do nothing: the engine has no country data.")
	}
	if wc.ingress.owns(hostOnly(s.Domain)) {
		add("domain", "A Kubernetes Ingress has the same name. This site is used and the Ingress is not.")
	}
	if tlsMinVersion(s.TLSMin) < tlsMinVersion("1.2") {
		add("tls_min", "TLS 1.1 is outdated and not allowed by PCI DSS. Use it only for old devices.")
	}
	usesTLS := s.TLS != "" && !strings.EqualFold(s.TLS, "off")
	if wc.certs != nil && usesTLS {
		if _, err := wc.certs.certificateFor(hostOnly(s.Domain)); err != nil {
			add("tls", "There is no usable certificate yet, so HTTPS does not work.")
		}
	}
	if s.Mtls.required() && !usesTLS {
		add("mtls", "Client certificates need HTTPS. Without it every visitor is refused.")
	}
	if s.OriginOptions.TLSVerify != nil && !*s.OriginOptions.TLSVerify {
		add("origin_options.tls_verify", "The certificate of the origin is not checked. Anyone between the WAF and the origin can read the traffic.")
	}
	return out
}

// ---- Command line -----------------------------------------------------------------

// wantValidate recognises `--validate`, `validate` and VALIDATE=1, each optionally
// followed by the file to check.
func wantValidate(args []string, defaultPath string) (on bool, sitesPath string) {
	on, sitesPath = env("VALIDATE", "") != "", defaultPath
	for i, a := range args {
		if i > 0 && (a == "--validate" || a == "-validate" || a == "validate") {
			on = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				sitesPath = args[i+1]
			}
		}
	}
	return on, sitesPath
}

func wantJSON(args []string) bool {
	for _, a := range args[1:] {
		if a == "--json" || a == "-json" {
			return true
		}
	}
	return false
}

// runValidate returns the exit code: 0 = every site can be served.
func runValidate(out io.Writer, sitesPath, defaultPolicy, engineOverride string, asJSON bool) int {
	content, err := os.ReadFile(sitesPath)
	var v verdict
	if err != nil {
		v = verdict{Errors: []verdictError{{Error: err.Error()}}, Warnings: []verdictWarning{}}
	} else {
		certs := newCertStore(env("CERTS_DIR", "/etc/aerish/certs"), func(string) *siteHandler { return nil })
		v = validateSites(content, newRouterBuilder(defaultPolicy, engineOverride, nil), nil,
			warningContext{geoLoaded: newCountryData(sitesPath).loaded(), certs: certs})
	}
	if asJSON {
		_ = json.NewEncoder(out).Encode(v)
	} else {
		printVerdict(out, sitesPath, v)
	}
	if !v.OK {
		return 1
	}
	return 0
}

func printVerdict(out io.Writer, sitesPath string, v verdict) {
	for _, e := range v.Errors {
		if e.Domain == "" {
			fmt.Fprintf(out, "FAIL  %s: %s\n", sitesPath, e.Error)
			continue
		}
		fmt.Fprintf(out, "FAIL  %s: %s\n", e.Domain, e.Error)
	}
	for _, w := range v.Warnings {
		fmt.Fprintf(out, "WARN  %s: %s: %s\n", w.Domain, w.Field, w.Message)
	}
	if v.OK {
		fmt.Fprintf(out, "OK: %d site(s) valid\n", v.Sites)
		return
	}
	fmt.Fprintf(out, "FAILED: %d problem(s), the configuration is rejected\n", len(v.Errors))
}
