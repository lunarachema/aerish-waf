package main

// SecLang for one site: CRS set-up, Aerish rule layers, exceptions and engine mode,
// in the order Coraza must read them, plus the compiler for it.

import (
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// Mappings mirror the Console (server.js): MODES, POLICIES, POLICY_THRESHOLD.
var modeEngine = map[string]string{"off": "Off", "monitor": "DetectionOnly", "block": "On"}
var policyParanoia = map[string]int{"basic": 1, "standard": 2, "strict": 3}
var policyAnomaly = map[string]int{"basic": 10, "standard": 5, "strict": 3}

// defaultCRSAllowedMethods is the CRS 911100 method allowlist for every site that does
// not set crs_allowed_methods: the CRS default plus the REST verbs. TRACE/TRACK/CONNECT
// and WebDAV verbs stay blocked.
const defaultCRSAllowedMethods = "GET HEAD POST OPTIONS PUT PATCH DELETE"

// crsAllowedMethods returns the space-separated tx.allowed_methods value for a site.
// Entries are upper-cased and must be plain method tokens (A-Z, max 20 chars); anything
// else is dropped so a hand-edited sites.json can never inject SecLang. An empty or
// fully-invalid list falls back to defaultCRSAllowedMethods.
func crsAllowedMethods(s site) string {
	seen := make(map[string]bool, len(s.CRSAllowedMethods))
	var out []string
	for _, raw := range s.CRSAllowedMethods {
		m := strings.ToUpper(strings.TrimSpace(raw))
		if m == "" || len(m) > 20 || seen[m] {
			continue
		}
		valid := true
		for _, c := range m {
			if c < 'A' || c > 'Z' {
				valid = false
				break
			}
		}
		if !valid {
			log.Printf("[aerish-coraza] %s: ignoring invalid crs_allowed_methods entry %q", s.Domain, raw)
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	if len(out) == 0 {
		return defaultCRSAllowedMethods
	}
	return strings.Join(out, " ")
}

// contentTypes is what CRS 920420 accepts: its own list and what current applications
// send. The body of each of them is read by bodyscan.go or is a plain file.
var contentTypes = []string{
	"application/x-www-form-urlencoded", "multipart/form-data", "multipart/related", "multipart/mixed",
	"application/json", "application/ld+json", "application/vnd.api+json", "application/problem+json", "application/merge-patch+json",
	"application/json-patch+json", "application/graphql", "application/graphql+json", "application/x-ndjson",
	"application/cloudevents+json", "application/cloudevents-batch+json", "application/fhir+json", "application/activity+json",
	"application/manifest+json", "application/reports+json", "application/csp-report", "application/xml", "text/xml", "application/soap+xml",
	"text/plain", "text/csv", "text/x-component", "application/octet-stream",
	"application/offset+octet-stream", "application/pdf", "application/zip", "image/jpeg", "image/png", "image/webp", "image/gif",
	"image/heic", "image/avif", "video/mp4", "video/webm", "audio/mpeg", "audio/mp4", "audio/ogg", "audio/webm", "audio/wav",
	"application/grpc", "application/grpc-web", "application/grpc-web+proto", "application/protobuf", "application/x-protobuf",
}

func allowedContentTypes() string {
	return "|" + strings.Join(contentTypes, "| |") + "|"
}

// restrictedExtensions is the list of CRS 920440 without the types that sites publish on
// purpose: certificates (.cer, .csr), XML schemas (.xsd), and .com, because an address may
// end in the name of a site.
const restrictedExtensions = ".asa/ .asax/ .ascx/ .backup/ .bak/ .bat/ .cdx/ .cfg/ .cmd/ .config/ .conf/ .cs/ .csproj/ .dat/ .db/ .dbf/ .dll/ .dos/ " +
	".htr/ .htw/ .ida/ .idc/ .idq/ .inc/ .ini/ .key/ .licx/ .lnk/ .log/ .mdb/ .old/ .pass/ .pdb/ .pem/ .pol/ .printer/ .pwd/ .rdb/ " +
	".resources/ .resx/ .sql/ .swp/ .sys/ .vb/ .vbs/ .vbproj/ .vsdisco/ .webinfo/ .xsx/"

// secretFields are fields whose content is any mixture of signs: passwords and tokens
// against forged forms. The word lists of SQL and HTML rules do not look at them, in forms
// and in JSON. Two rules of their own do, which need a working injection.
var secretFields = []string{
	"password", "passwd", "pwd", "pass", "passphrase", "current_?password", "old_?password", "new_?password", "password[12]",
	"password_?confirmation", "confirm_?password", "repeat_?password", "retype_?password", "kata_?sandi",
	"csrf_?token", "_?csrf", "authenticity_token", "__RequestVerificationToken", "_token", "csrfmiddlewaretoken",
}

func secretFieldLines(on protectionCfg) []string {
	target := `ARGS:/(?i)^(?:json\.)?(?:.*[._\[])?(?:` + strings.Join(secretFields, "|") + `)\]?$/`
	lines := []string{
		`SecRuleUpdateTargetByTag attack-sqli "!` + target + `"`,
		`SecRuleUpdateTargetByTag attack-xss "!` + target + `"`,
	}
	const actions = `,phase:2,deny,status:403,log,t:none,t:urlDecodeUni,severity:'CRITICAL',tag:'aerish-secret-field',`
	if on.SQLi == nil || *on.SQLi {
		lines = append(lines, `SecRule `+target+` "@detectSQLiSecret" "id:10000040`+actions+`tag:'attack-sqli',msg:'Aerish: SQL injection in a password or token field'"`)
	}
	if on.XSS == nil || *on.XSS {
		lines = append(lines, `SecRule `+target+` "@detectXSSContent" "id:10000041`+actions+`tag:'attack-xss',msg:'Aerish: script in a password or token field'"`)
	}
	return lines
}

// foreignInclude: CRS 931130 is limited to addresses of programs (evidence.go). For
// parameters that usually name a file to be loaded, every foreign address counts.
const foreignInclude = `SecRule ARGS:/(?i)^(?:file|filename|page|include|inc|template|tpl|module|mod|root|dir|folder|theme|layout|lang|document|path)$/ "@rx (?i)^\s*(?:https?|ftps?)://([^/?#\\]+)" ` +
	`"id:10000042,phase:2,deny,status:403,log,capture,t:none,t:urlDecodeUni,severity:'CRITICAL',tag:'attack-rfi',msg:'Aerish: address of another site in a parameter that names a file',chain"` + "\n" +
	`SecRule TX:1 "!@endsWith %{request_headers.host}"`

// resolvedSiteEngine returns the effective SecRuleEngine value for one site.
// Keeping this separate lets buildRouter skip the expensive CRS compilation
// entirely for pass-through sites while retaining every pre-WAF policy layer.
func resolvedSiteEngine(s site, engineOverride string) string {
	engine := engineOverride
	if engine == "" {
		engine = modeEngine[strings.ToLower(strings.TrimSpace(s.Mode))]
		if engine == "" {
			engine = "On"
		}
	}
	return engine
}

// heartbeatCrashPCExclusion takes ONE key out of CRS 942450 (PL2, "SQL hex encoding")
// on ONE endpoint. FULL machine firmware >= 0.3.71 reports a stored coredump in its
// heartbeat as diagnostics.crash.pc = "0x4201a3c4" (printf "0x%08lx"); 942450 alone
// scores the whole PL2 threshold, so a machine with a coredump lost every heartbeat
// (server clock, OTA info) on staging (2026-11-19, request 237ab264af8b6c57).
// The target is only removed for POST /v2/guest/mesin-kartu/heartbeat while that value
// is nothing but a hex literal; any other content in it, every other key and every
// other rule (942100 libinjection, 942xxx SQLi, XSS, RCE) still inspects the body.
// Phase 2 and placed BEFORE the CRS include, so it runs ahead of 942450 in the same
// phase. ctl:ruleRemoveTargetById needs a literal key, which this is. Coraza compiles
// @rx as (?sm), so the value check uses \A...\z, not ^...$ (a later line could match).
var heartbeatCrashPCExclusion = []string{
	`SecRule REQUEST_FILENAME "@streq /v2/guest/mesin-kartu/heartbeat" "id:10000020,phase:2,pass,nolog,t:none,chain"`,
	`SecRule REQUEST_METHOD "@streq POST" "t:none,chain"`,
	`SecRule ARGS:json.diagnostics.crash.pc "@rx \A0[xX][0-9a-fA-F]{1,16}\z" "t:none,ctl:ruleRemoveTargetById=942450;ARGS:json.diagnostics.crash.pc"`,
}

// bracketPathExclusion: CRS 4.25 also looks for shell patterns in the path, and there square
// brackets are ordinary: /app/[slug]/page.js of Next.js, Foto[1].jpg. 932130 (glob) and 932240
// (evasion) skip a path that has none of the other characters these two look for. A path like
// $(id) is still checked, and so are brackets in parameters, bodies and cookies.
const bracketPathExclusion = `SecRule REQUEST_FILENAME "!@rx [$<>\x60\x22\x27\x5c]" "id:10000021,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=932130;REQUEST_FILENAME,ctl:ruleRemoveTargetById=932240;REQUEST_FILENAME"`

// nextPageCodeExclusion: when a visitor goes to another page of a Next.js site, the browser asks
// for it with ?_rsc=<code>. The code is a hash that Next.js makes: up to 5 characters of base36 in
// older versions, 12 bytes in base64url in newer ones. Now and then it looks like SQL, mostly once
// 10134 has decoded it: about 1 in 3,000 of the new ones was refused, and always again for the
// same step from page to page (for example /admin/cart).
// The rules for SQL and scripts that read the arguments skip _rsc while it is there once and has
// exactly one of these two shapes. Everything else in it, and the address as a whole, is still
// checked. Phase 2, so that a field of the same name in the body counts too, and in front of CRS.
var nextPageCodeExclusion = []string{
	`SecRule &ARGS:_rsc "@eq 1" "id:10000022,phase:2,pass,nolog,t:none,chain"`,
	`SecRule ARGS:_rsc "@rx \A(?:[0-9a-z]{1,5}|[0-9A-Za-z_-]{16})\z" "t:none,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:_rsc,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:_rsc"`,
}

// nextFileExclusion: Next.js names its files after their content. Since it builds with Turbopack
// that is a digit and 12 characters of a-z, 0-9, "_" and "-". In one name of 900 there is a "--"
// where libinjection reads SQL with a comment. CRS 942101 (policy standard and strict) then
// refused the file and with it every page that needs it, until the next release (for example
// /_next/static/chunks/0-rtjjt--jeyu.js); with 460 files that is two releases in five.
// Only this rule leaves out only the path, while all of it is made of plain names in the folder
// of these files: without a quote, blank, bracket, "=" or "%" the most that is left of SQL is a
// number with a comment behind it. No name may start with a dot, so the path stays in the folder.
const nextFileExclusion = `SecRule REQUEST_FILENAME "@rx \A/_next/static(?:/[0-9A-Za-z_-][0-9A-Za-z_.-]*)+\z" "id:10000023,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942101;REQUEST_BASENAME,ctl:ruleRemoveTargetById=942101;REQUEST_FILENAME"`

// siteWAFDirectives creates the immutable SecLang program for one site's
// effective policy. The exact string is also the cache key: sites with identical
// directives safely share one coraza.WAF because NewTransaction is concurrency-safe.
func siteWAFDirectives(s site, defaultPolicy, engineOverride string) string {
	policy := strings.ToLower(strings.TrimSpace(s.Policy))
	if _, ok := policyParanoia[policy]; !ok {
		policy = defaultPolicy
	}
	paranoia := policyParanoia[policy]
	anomaly := policyAnomaly[policy]

	engine := resolvedSiteEngine(s, engineOverride)

	lines := []string{
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		// Paranoia + anomaly threshold via high, non-reserved IDs AFTER crs-setup
		// (which owns the 900xxx band), same technique as the nginx path.
		`SecAction "id:10000001,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=` + strconv.Itoa(paranoia) + `"`,
		`SecAction "id:10000002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=` + strconv.Itoa(anomaly) + `"`,
		// Method allowlist for CRS 911100. crs-setup.conf.example leaves it unset, so
		// REQUEST-901 falls back to "GET HEAD POST OPTIONS" and every PUT/PATCH/DELETE
		// of a REST API is blocked. 901 only applies its default when the var is still
		// unset, so setting it here (before the CRS include) wins.
		`SecAction "id:10000003,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=` + crsAllowedMethods(s) + `'"`,
		`SecAction "id:10000004,phase:1,pass,nolog,t:none,setvar:'tx.allowed_request_content_type=` + allowedContentTypes() + `'"`,
		`SecAction "id:10000005,phase:1,pass,nolog,t:none,setvar:'tx.restricted_extensions=` + restrictedExtensions + `'"`,
		// CRS 4.25 can look into the attributes of XML (GHSA-6jp8-c2w2-x7wr), but the LTS
		// releases do so only when this is set.
		`SecAction "id:10000006,phase:1,pass,nolog,t:none,setvar:tx.crs_xml_attr_inspect=1"`,
	}
	// Whole-word replacements for CRS 932235/932236 (crs_rce_variants.go). They must sit
	// BEFORE the CRS include so they run ahead of the phase-2 blocking evaluation
	// (949xxx); each replaced stock rule is removed right after the include.
	rceVariants, _ := crsRCEVariants()
	lines = append(lines, rceVariants...)
	lines = append(lines, heartbeatCrashPCExclusion...)
	lines = append(lines, bracketPathExclusion)
	lines = append(lines, nextPageCodeExclusion...)
	lines = append(lines, nextFileExclusion)
	lines = append(lines, "SecArgumentsLimit "+strconv.Itoa(2*mostSuspicious+queryArguments))
	lines = append(lines, bodyProblemRules()...)
	lines = append(lines, "Include @owasp_crs/*.conf")
	for _, v := range crsWordVariants {
		lines = append(lines, "SecRuleRemoveById "+v.stockID)
	}
	// CRS 921230 (strict) refuses every Range header, so no video could be wound forward;
	// 920190 to 920202 still refuse the dangerous ones.
	lines = append(lines, "SecRuleRemoveById 921230")
	// CRS 931130 (PL2, "off-domain reference") flags EVERY absolute URL to another host.
	// In a JSON API body that is ordinary data (thumbnail_url, youtube_url, website...),
	// never a PHP include() argument, so JSON body args leave 931130 only. Query/form/
	// cookie values stay covered, and the PL1 RFI rules (931100 IP-literal URL, 931110
	// include-style param names, 931120 trailing `?`) still see JSON args.
	// Compile-time update placed directly after the include, i.e. BEFORE any per-site
	// removal (rule_exceptions, protection toggles), so 931130 always exists here.
	// (Coraza's runtime ctl:ruleRemoveTargetById only takes literal keys, no regex.)
	lines = append(lines, `SecRuleUpdateTargetById 931130 "!ARGS:/^(?:json|grpc)\./"`)
	// JSON URL fields (content_url, thumbnail_url, youtube_url, contentUrl, url, ...)
	// carry signed asset links whose file names are whatever teachers upload:
	// "RPP Matematika.pdf" decodes to a space before the `?` of the signature query,
	// which CRS 932200 (PL2, RCE bypass technique) reads as shell syntax; a `/xhtml/`
	// path segment trips CRS 941130 (XSS attribute names). The literal %xx of an
	// encoded URL also scores 920230 (multiple URL encoding) and a long signed query
	// scores 942430 (> 12 special characters); together they reach the PL2 threshold.
	// Only these four rules lose JSON *url fields: every other XSS/RCE/SQLi rule
	// (javascript: links, `;id`, `"><script>`, `' OR '1'='1`) still inspects them.
	// Same compile-time placement as above. gRPC fields have numbers in place of names, so
	// there the value decides what is a URL (grpc_message.go).
	for _, id := range []string{"920230", "932200", "941130", "942430"} {
		lines = append(lines, `SecRuleUpdateTargetById `+id+` "!ARGS:/(?i)^(?:json|grpc)\..*url$/"`)
	}
	// Aerish parity layers, loaded VERBATIM from the SAME nginx SecLang .conf files the
	// nginx+ModSecurity data plane uses (rules.go reads them off AERISH_RULES_DIR):
	// managed rules + semantic layer go after the CRS include, credential/session FP
	// exclusions go LAST. Using the real .conf (not a Go re-translation) is what
	// guarantees DECISION PARITY with nginx for the shadow diff - a single source of
	// truth for both data planes. A missing mount degrades gracefully (rules.go logs +
	// returns empty), it never fails the site.
	//
	// Order (matches the nginx rules-chain and each layer's contract):
	//   1. after the CRS include: managed + semantic rules (ADD deny rules; must follow
	//      the CRS include), then protection toggles (SecRuleRemoveByTag strips CRS
	//      groups a site turned off).
	//   2. credential/session FP exclusions: they edit the targets of rules above, so every
	//      rule must already be registered.
	//   3. per-site rule_exceptions (SecRuleRemoveById).
	aerishAfterCRS, aerishExclusions := aerishRuleLines()
	lines = append(lines, aerishAfterCRS...)
	// Per-site semantic opt-out. The mounted layer registers the aerish-semantic rules
	// (ids 10100-10199, tag aerish-semantic) inside THIS engine, so a site with
	// semantic:{enabled:false} disables just that layer by removing the tag. (Unlike the
	// shared nginx include we CAN remove-by-tag here: the rules live in this very engine.)
	if !s.Semantic.on() {
		lines = append(lines, "SecRuleRemoveByTag aerish-semantic")
	}
	if paranoia > 1 {
		lines = append(lines, foreignInclude)
	}
	lines = append(lines, protectionDirectives(s.Protection)...)
	// Aerish credential/session FP exclusions, after all rules that they change.
	lines = append(lines, aerishExclusions...)
	lines = append(lines, secretFieldLines(s.Protection)...)
	// The exceptions of the owner, when every rule is there.
	for _, id := range removedRules(s, time.Now()) {
		lines = append(lines, "SecRuleRemoveById "+strconv.Itoa(id))
	}
	// SecRuleEngine LAST so mode wins over any include default.
	lines = append(lines, "SecRuleEngine "+engine)

	return strings.Join(lines, "\n")
}

func compileSiteWAF(directives string) (coraza.WAF, error) {
	if err := checkCRS(); err != nil {
		return nil, err
	}
	files, _ := tunedCRS()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(files).WithDirectives(directives))
	rxCompiled.prepare()
	return waf, err
}

// buildSiteWAF compiles a standalone Coraza WAF instance from a site's policy.
// buildRouter uses the same directives through a per-snapshot shared cache.
func buildSiteWAF(s site, defaultPolicy, engineOverride string) (coraza.WAF, error) {
	return compileSiteWAF(siteWAFDirectives(s, defaultPolicy, engineOverride))
}
