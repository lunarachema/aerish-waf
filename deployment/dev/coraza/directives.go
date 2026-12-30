package main

// SecLang for one site: CRS set-up, Aerish rule layers, exceptions and engine mode,
// in the order Coraza must read them, plus the compiler for it.

import (
	"fmt"
	"log"
	"strconv"
	"strings"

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
	"text/plain", "text/csv", "text/calendar", "text/vcard", "text/x-component", "text/html", "text/markdown", "application/octet-stream",
	"application/offset+octet-stream", "binary/octet-stream", "application/pdf", "application/rtf", "application/epub+zip",
	"application/zip", "application/x-zip-compressed", "application/gzip", "application/x-gzip", "application/x-tar", "application/x-7z-compressed",
	"application/vnd.rar", "application/x-rar-compressed", "application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation", "application/vnd.oasis.opendocument.text",
	"application/vnd.oasis.opendocument.spreadsheet", "application/vnd.oasis.opendocument.presentation",
	"image/jpeg", "image/jpg", "image/png", "image/webp", "image/gif", "image/bmp", "image/tiff", "image/svg+xml", "image/x-icon", "image/vnd.microsoft.icon",
	"image/heic", "image/heif", "image/avif", "video/mp4", "video/webm", "video/quicktime", "video/3gpp", "video/mpeg", "video/ogg", "video/x-matroska", "video/x-msvideo",
	"audio/mpeg", "audio/mp3", "audio/mp4", "audio/x-m4a", "audio/aac", "audio/ogg", "audio/webm", "audio/wav", "audio/x-wav", "audio/flac", "audio/3gpp", "audio/amr",
	"application/grpc", "application/grpc-web", "application/grpc-web+proto", "application/protobuf", "application/x-protobuf",
}

func allowedContentTypes() string {
	return "|" + strings.Join(contentTypes, "| |") + "|"
}

// contentCharsets is the list of CRS 920480 with the name that some programs give UTF-8.
const contentCharsets = "|utf-8| |utf8| |iso-8859-1| |iso-8859-15| |windows-1252|"

// restrictedHeaders is the list of CRS 920450 without /expect/. curl and the libraries of AWS
// and .NET send "Expect: 100-continue" before a large body, and net/http answers it. The headers
// that name another method have rules of their own (otherMethodRules), and so has Content-Range.
const (
	restrictedHeaders = "/content-encoding/ /proxy/ /x-middleware-subrequest/"
	webDAVHeaders     = " /lock-token/ /if/"
)

// otherMethodRules: the editor of WordPress and many other programs send POST and name PUT, PATCH
// or DELETE in a header, because some networks let nothing else through. That is accepted like the
// field _method (920650), when the site accepts the method. The rules for paths and methods of a
// site know such a header too (methodReadings). The points are those of CRS 920450.
func otherMethodRules() []string {
	var targets []string
	for _, h := range overrideHeaders {
		// PHP makes one name of X-Http-Method and X_Http-Method.
		names := []string{"REQUEST_HEADERS:"}
		for i, word := range strings.Split(h, "-") {
			var longer []string
			for _, name := range names {
				if i == 0 {
					longer = append(longer, name+word)
				} else {
					longer = append(longer, name+"-"+word, name+"_"+word)
				}
			}
			names = longer
		}
		targets = append(targets, names...)
	}
	target := strings.Join(targets, "|")
	const (
		actions = `phase:2,pass,log,t:none,t:uppercase,severity:'CRITICAL',tag:'attack-protocol',tag:'paranoia-level/1'`
		points  = `setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'`
	)
	return []string{
		`SecRule ` + target + ` "!@within %{tx.allowed_methods}" "id:10000049,` + actions + `,msg:'Aerish: a header names a method that this site does not accept',` + points + `"`,
		`SecRule ` + target + ` "!@streq %{REQUEST_METHOD}" "id:10000050,` + actions + `,msg:'Aerish: a header names another method, but only POST may have one',chain"` + "\n" +
			`SecRule REQUEST_METHOD "!@streq POST" "t:none,` + points + `"`,
	}
}

// pieceRules: large files are often sent in pieces, and Content-Range says which piece it is. CRS
// refuses it, because an old Tomcat writes a piece sent with PUT into the folder of its sessions
// and then loads /x/session as one (CVE-2025-24813). The points are those of CRS 920450.
func pieceRules() []string {
	const end = `phase:2,pass,log,%s,severity:'CRITICAL',tag:'attack-protocol',tag:'paranoia-level/1',msg:'Aerish: %s',%s"`
	const points = `setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'`
	return []string{
		`SecRule REQUEST_HEADERS:Content-Range "!@rx (?i)^bytes\s+(?:\d+-\d+|\*)/(?:\d+|\*)$" "id:10000055,` + fmt.Sprintf(end, "t:none", "header Content-Range that names no piece of a file", points),
		`SecRule REQUEST_FILENAME "@rx (?i)[/.]session(?:;|$)" "id:10000056,` + fmt.Sprintf(end, "t:none,t:urlDecodeUni,t:normalizePath", "piece of a file for the sessions of Tomcat", "chain") + "\n" +
			`SecRule &REQUEST_HEADERS:Content-Range "@ge 1" "t:none,` + points + `"`,
		// "From here to the end" three times in a row: nobody needs that, and every one of them is a
		// copy of the file in the memory of an old server (CVE-2011-3192). A player asks for one.
		// So one such header is enough at every policy.
		`SecRule REQUEST_HEADERS:Range|REQUEST_HEADERS:Request-Range "@rx (?:\d+-\s*(?:,[\s,]*|$)){3}" "id:10000059,phase:2,deny,status:403,log,t:none,severity:'CRITICAL',tag:'attack-protocol',msg:'Aerish: header Range that asks for the same end of a file again and again'"`,
	}
}

// webDAVRules are for a site that accepts the methods of WebDAV (crs_allowed_methods), such as
// Nextcloud. Any kind of file is stored there with PUT, so the type says nothing. The content is
// read by the other rules all the same.
func webDAVRules(methods string) []string {
	if !strings.Contains(methods, "PROPFIND") {
		return nil
	}
	return []string{`SecRule REQUEST_METHOD "@streq PUT" "id:10000051,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920420,ctl:ruleRemoveById=10000039"`}
}

// restrictedExtensions is the list of CRS 920440 without the types that sites publish on
// purpose: certificates (.cer, .csr), XML schemas (.xsd), and .com, because an address may
// end in the name of a site.
const restrictedExtensions = ".asa/ .asax/ .ascx/ .backup/ .bak/ .bat/ .cdx/ .cfg/ .cmd/ .config/ .conf/ .cs/ .csproj/ .dat/ .db/ .dbf/ .dll/ .dos/ " +
	".htr/ .htw/ .ida/ .idc/ .idq/ .inc/ .ini/ .key/ .licx/ .lnk/ .log/ .mdb/ .old/ .pass/ .pdb/ .pem/ .pol/ .printer/ .pwd/ .rdb/ " +
	".resources/ .resx/ .sql/ .swp/ .sys/ .vb/ .vbs/ .vbproj/ .vsdisco/ .webinfo/ .xsx/"

// noSecretField matches when a request has no field for a password or token.
const noSecretField = 10000057

// secretFieldLines are the rules for the fields in randomFields (secretnames.go), for cookies
// with a session and for the header Authorization, which the other rules for SQL and HTML do
// not look at.
func secretFieldLines(on protectionCfg, paranoia int) []string {
	// Most requests have no such field, and to compare all names once costs less than for each rule.
	lines := []string{`SecRule &ARGS:` + randomFieldKey + ` "@eq 0" "id:` + strconv.Itoa(noSecretField) + `,phase:2,pass,nolog,t:none,skipAfter:NO_SECRET_FIELD"`}
	add := func(on *bool, id int, target, operator, steps, kind, msg string) {
		if on == nil || *on {
			lines = append(lines, fmt.Sprintf(`SecRule %s "@%s" "id:%d,phase:2,deny,status:403,log,%s,severity:'CRITICAL',tag:'%s',tag:'%s',msg:'Aerish: %s'"`,
				target, operator, id, steps, secretFieldTag, kind, msg))
		}
	}
	// multiMatch: '+'% has to be read before + becomes a blank.
	add(on.SQLi, 10000040, "ARGS:"+randomFieldKey, "detectSQLiSecret", "t:none,t:urlDecodeUni,multiMatch", "attack-sqli", "SQL injection in a password or token field")
	add(on.XSS, 10000041, "ARGS:"+randomFieldKey, "scriptInSecret", "t:none,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode", "attack-xss", "script in a password or token field")
	add(on.RCE, 10000053, "ARGS:"+randomFieldKey, "commandInSecret", "t:none,t:urlDecodeUni", "attack-rce", "command in a password or token field")
	// As in CRS 920270 and 920271, but %0C stays what it is.
	signs := "9,10,13,32-126,128-255"
	if paranoia == 1 {
		signs = "1-255"
	}
	add(on.Protocol, 10000054, "ARGS:"+randomFieldKey, "validateByteRange "+signs, "t:none", "attack-protocol", "control character in a password or token field")
	lines = append(lines, "SecMarker NO_SECRET_FIELD")
	// Is it a session? That comes second: to compare all names costs more than to read the values.
	add(on.SQLi, 10000043, "REQUEST_COOKIES|REQUEST_HEADERS:Authorization", "sqlInSession", "chain,t:none", "attack-sqli", "SQL injection in a session cookie or the header Authorization")
	add(on.XSS, 10000044, "REQUEST_COOKIES|REQUEST_HEADERS:Authorization", "scriptInSession", "chain,t:none", "attack-xss", "script in a session cookie or the header Authorization")
	for i, line := range lines {
		if strings.Contains(line, "chain,") {
			lines[i] += "\n" + `SecRule MATCHED_VARS_NAMES "@nameOfSession" "t:none"`
		}
	}
	return lines
}

// addressRules look at each part of an address by itself, at decoded cookies and at fields that are
// encoded twice (addressparts.go).
func addressRules(on protectionCfg, paranoia int) []string {
	var lines []string
	sure := ""
	if paranoia == 1 {
		sure = "ForSure"
	}
	add := func(on *bool, id int, targets, operator, kind, msg string) {
		if on == nil || *on {
			lines = append(lines, fmt.Sprintf(`SecRule %s "@%s" "id:%d,phase:2,deny,status:403,log,t:none,severity:'CRITICAL',tag:'%s',msg:'Aerish: %s'"`, targets, operator, id, kind, msg))
		}
	}
	add(on.SQLi, 10000045, "REQUEST_FILENAME|REQUEST_HEADERS:Referer", "sqlInAddress"+sure, "attack-sqli", "SQL injection in a part of an address")
	add(on.RCE, 10000046, "REQUEST_FILENAME|REQUEST_HEADERS:Referer", "commandInAddress"+sure, "attack-rce", "command in a part of an address")
	add(on.RCE, 10000047, "REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer", "codeInName"+sure, "attack-rce", "program code in the header User-Agent or Referer")
	add(on.RCE, 10000048, "REQUEST_COOKIES", "commandInCookie", "attack-rce',tag:'"+secretFieldTag, "encoded command in a cookie") // also in sessions
	add(on.RCE, 10000058, "ARGS", "commandTwice", "attack-rce", "command that is encoded twice")
	return lines
}

// stripeExclusion: Stripe sends the visitor back with ?session_id=cs_live_..., which is the number
// of a payment. For CRS 943110 it is a session that another site wants to impose. No other site can
// send this Referer.
const stripeExclusion = `SecRule ARGS_GET:session_id "@rx ^cs_(?:live|test)_\w+$" "id:10000052,phase:1,pass,nolog,t:none,chain"` + "\n" +
	`SecRule REQUEST_HEADERS:Referer "@rx ^https://(?:checkout|buy|pay)\.stripe\.com/" "t:none,ctl:ruleRemoveTargetById=943110;ARGS_NAMES:session_id"`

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
// refused the file and with it every page that needs it, until the next release (for
// example /_next/static/chunks/0-rtjjt--jeyu.js); with 460 files that is two releases in five.
// Only this rule leaves out only the path, while all of it is made of plain names in the folder
// of these files: without a quote, blank, bracket, "=" or "%" the most that is left of SQL is a
// number with a comment behind it. No name may start with a dot, so the path stays in the folder.
const nextFileExclusion = `SecRule REQUEST_FILENAME "@rx \A/_next/static(?:/[0-9A-Za-z_-][0-9A-Za-z_.-]*)+\z" "id:10000023,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942101;REQUEST_BASENAME,ctl:ruleRemoveTargetById=942101;REQUEST_FILENAME"`

// siteWAFDirectives creates the immutable SecLang program for one site's
// effective policy. The exact string is also the cache key: sites with identical
// directives safely share one coraza.WAF because NewTransaction is concurrency-safe.
func siteWAFDirectives(s site, defaultPolicy, engineOverride string) string {
	return siteDirectives(s, defaultPolicy, engineOverride, virtualPatches.get().text)
}

// siteDirectives is the same with other virtual patches (vpatch.go).
func siteDirectives(s site, defaultPolicy, engineOverride, patches string) string {
	policy := strings.ToLower(strings.TrimSpace(s.Policy))
	if _, ok := policyParanoia[policy]; !ok {
		policy = defaultPolicy
	}
	paranoia := policyParanoia[policy]
	anomaly := policyAnomaly[policy]

	engine := resolvedSiteEngine(s, engineOverride)

	methods, restricted := crsAllowedMethods(s), restrictedHeaders
	webDAV := webDAVRules(methods)
	if webDAV == nil {
		restricted += webDAVHeaders
	}
	lines := []string{
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		// Paranoia + anomaly threshold via high, non-reserved IDs AFTER crs-setup
		// (which owns the 900xxx band), so that they count.
		`SecAction "id:10000001,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=` + strconv.Itoa(paranoia) + `"`,
		`SecAction "id:10000002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=` + strconv.Itoa(anomaly) + `"`,
		// Method allowlist for CRS 911100. crs-setup.conf.example leaves it unset, so
		// REQUEST-901 falls back to "GET HEAD POST OPTIONS" and every PUT/PATCH/DELETE
		// of a REST API is blocked. 901 only applies its default when the var is still
		// unset, so setting it here (before the CRS include) wins.
		`SecAction "id:10000003,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=` + methods + `'"`,
		`SecAction "id:10000004,phase:1,pass,nolog,t:none,setvar:'tx.allowed_request_content_type=` + allowedContentTypes() + `'"`,
		`SecAction "id:10000008,phase:1,pass,nolog,t:none,setvar:'tx.allowed_request_content_type_charset=` + contentCharsets + `'"`,
		`SecAction "id:10000005,phase:1,pass,nolog,t:none,setvar:'tx.restricted_extensions=` + restrictedExtensions + `'"`,
		`SecAction "id:10000007,phase:1,pass,nolog,t:none,setvar:'tx.restricted_headers_basic=` + restricted + `'"`,
		// Every cookie is compared with every rule. In phase 1, so a request with thousands of
		// them is refused before that. Browsers keep at most 180 for a site.
		`SecRule &REQUEST_COOKIES "@gt ` + strconv.Itoa(mostCookies) + `" "id:10000038,phase:1,deny,status:403,log,t:none,msg:'Aerish: too many cookies',severity:'CRITICAL',tag:'aerish-body',tag:'attack-protocol'"`,
		// CRS 4.25 can look into the attributes of XML (GHSA-6jp8-c2w2-x7wr), but the LTS
		// releases do so only when this is set.
		`SecAction "id:10000006,phase:1,pass,nolog,t:none,setvar:tx.crs_xml_attr_inspect=1"`,
	}
	// Whole-word replacements for CRS 932235/932236 (crs_rce_variants.go). They must sit
	// BEFORE the CRS include so they run ahead of the phase-2 blocking evaluation
	// (949xxx); each replaced stock rule is removed right after the include.
	rceVariants, _ := crsRCEVariants()
	lines = append(lines, rceVariants...)
	lines = append(lines, bracketPathExclusion)
	lines = append(lines, nextPageCodeExclusion...)
	lines = append(lines, nextFileExclusion)
	lines = append(lines, otherMethodRules()...)
	lines = append(lines, pieceRules()...)
	lines = append(lines, webDAV...)
	lines = append(lines, stripeExclusion)
	lines = append(lines, "SecArgumentsLimit "+strconv.Itoa(2*mostSuspicious+queryArguments))
	lines = append(lines, bodyProblemRules()...)
	lines = append(lines, unreadPageRule)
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
	// removal (protection toggles), so 931130 always exists here.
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
	// The Aerish rules, from the files that rules.go reads. The order counts:
	//   1. after the CRS include: managed + semantic rules (ADD deny rules; must follow
	//      the CRS include), the virtual patches (vpatch.go), then protection toggles
	//      (SecRuleRemoveByTag strips CRS groups a site turned off).
	//   2. credential/session FP exclusions: they edit the targets of rules above, so every
	//      rule must already be registered. Those by tag are not in here, see secretnames.go.
	// The exceptions of the owner are not in here: they count for each request (exceptions.go).
	aerishAfterCRS, aerishExclusions := aerishRuleLines()
	lines = append(lines, aerishAfterCRS...)
	if patches != "" {
		lines = append(lines, patchesBegin, patches, patchesEnd) // see patchesIn
	}
	// Per-site semantic opt-out. The mounted layer registers the aerish-semantic rules
	// (ids 10100-10199, tag aerish-semantic) inside THIS engine, so a site with
	// semantic:{enabled:false} disables just that layer by removing the tag.
	if !s.Semantic.on() {
		lines = append(lines, "SecRuleRemoveByTag aerish-semantic")
	}
	if paranoia > 1 {
		lines = append(lines, foreignInclude)
	}
	lines = append(lines, protectionDirectives(s.Protection)...)
	// Aerish credential/session FP exclusions, after all rules that they change.
	lines = append(lines, aerishExclusions...)
	lines = append(lines, secretFieldLines(s.Protection, paranoia)...)
	lines = append(lines, addressRules(s.Protection, paranoia)...)
	// SecRuleEngine LAST so mode wins over any include default.
	lines = append(lines, "SecRuleEngine "+engine)

	return strings.Join(lines, "\n")
}

func compileSiteWAF(directives string) (coraza.WAF, error) {
	if err := checkCRS(); err != nil {
		return nil, err
	}
	files, _ := tunedCRS()
	waf, err := newSiteWAF(coraza.NewWAFConfig().WithRootFS(files).WithDirectives(directives))
	rxCompiled.prepare()
	if err != nil {
		return nil, err
	}
	waf.patches = patchFieldsOf(patchesIn(directives))
	return waf, nil
}

// buildSiteWAF compiles a standalone Coraza WAF instance from a site's policy.
// buildRouter uses the same directives through a per-snapshot shared cache.
func buildSiteWAF(s site, defaultPolicy, engineOverride string) (coraza.WAF, error) {
	return compileSiteWAF(siteWAFDirectives(s, defaultPolicy, engineOverride))
}
