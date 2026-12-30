package main

// Annotations of an Ingress. waf.aerish.com/* are ours. The common ones of ingress-nginx
// are understood too, so that a cluster can move over without touching every Ingress.
//
// An annotation that is not supported is reported as a Warning event. When leaving it out
// would open something that was closed (a password, a client certificate), the Ingress is
// answered with 503 instead of being served without it.

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	ownPrefix   = groupName + "/"
	nginxPrefix = "nginx.ingress.kubernetes.io/"
)

// ingressOptions is what the annotations of one Ingress say.
type ingressOptions struct {
	settings map[string]any // for the whole host, in the words of sites.json
	aliases  []string       // more hosts for the same rules
	refuse   string         // not empty: answer 503, for this reason
	canary   *canaryAsk     // not a route of its own: gets a part of the visitors of another (canary.go)
	auth     *authAsk       // access.go
	cors     *engineCORS    // access.go
	forceTLS bool           // redirect to HTTPS even without a certificate here
	redirect *bool          // nil = redirect when the host has a certificate

	scheme         string // http, https, h2c or h2; empty = what the Service says, or http
	grpc           bool
	verify         bool
	serverName     string
	connectTimeout int
	timeout        *int
	regex          bool
	rewrite        string
	replacePrefix  *string
	sticky         *engineSticky
	allowIPs       []string
	blockIPs       []string
}

// closesSomething lists how annotations begin that protect an application. What is supported
// of them never gets here.
var closesSomething = []string{
	"auth-", "satisfy", "enable-global-auth", "configuration-snippet", "server-snippet", "ssl-passthrough",
	"enable-access-restriction",
	// Address lists with a mistake in the name.
	"allow", "whitelist", "block-", "deny",
}

// harmless ones only tune nginx, or ask for what this engine does anyway.
var harmless = map[string]bool{
	"proxy-buffering": true, "proxy-buffer-size": true, "proxy-buffers-number": true, "proxy-busy-buffers-size": true,
	"proxy-max-temp-file-size": true, "client-body-buffer-size": true, "proxy-request-buffering": true, "proxy-http-version": true,
	"proxy-send-timeout": true, "proxy-next-upstream": true, "proxy-next-upstream-tries": true, "proxy-next-upstream-timeout": true,
	"service-upstream": true, "load-balance": true, "upstream-hash-by": true, "websocket-services": true, "enable-access-log": true,
	"enable-rewrite-log": true, "enable-modsecurity": true, "enable-owasp-core-rules": true, "limit-burst-multiplier": true,
	"ssl-prefer-server-ciphers": true, "http2-push-preload": true, "enable-opentelemetry": true, "enable-opentracing": true,
	"proxy-ssl-server-name": true, "proxy-ssl-protocols": true, "proxy-ssl-ciphers": true, "preserve-trailing-slash": true,
	// Every request is checked anew, on connections that are used again anyway.
	"auth-cache-key": true, "auth-cache-duration": true, "auth-keepalive": true, "auth-keepalive-requests": true,
	"auth-keepalive-timeout": true, "auth-keepalive-share-vars": true,
	// A visitor keeps his pod while it is there, and with "off" he has none.
	"affinity-mode": true, "session-cookie-path": true, "session-cookie-change-on-failure": true,
}

var groupSign = regexp.MustCompile(`\$(\d)`)

type warnFunc func(reason, format string, args ...any)

func readAnnotations(annotations map[string]string, warn warnFunc) ingressOptions {
	o := ingressOptions{settings: map[string]any{}}
	access, canary := map[string]annotation{}, map[string]annotation{}
	keys := make([]string, 0, len(annotations))
	for k := range annotations {
		if strings.HasPrefix(k, ownPrefix) || strings.HasPrefix(k, nginxPrefix) {
			keys = append(keys, k)
		}
	}
	// Ours sort after "nginx." and so have the last word.
	sort.Strings(keys)
	limitRPS, burst, factor := 0, -1, 5
	var refusals []string
	for _, key := range keys {
		value := strings.TrimSpace(annotations[key])
		own := strings.HasPrefix(key, ownPrefix)
		name := strings.TrimPrefix(strings.TrimPrefix(key, ownPrefix), nginxPrefix)
		switch {
		case accessNames[name] || own && name == verifyAuthURL:
			access[name] = annotation{key, value}
			continue
		case canaryNames[name]:
			canary[name] = annotation{key, value}
			continue
		}
		wrong := func(want string) { warn("InvalidAnnotation", "%s: %q is not %s. It is not used.", key, value, want) }
		flag := func(set func(bool)) {
			switch strings.ToLower(value) {
			case "true":
				set(true)
			case "false":
				set(false)
			default:
				wrong("true or false")
			}
		}
		number := func(min, max int, set func(int)) {
			n, err := strconv.Atoi(value)
			if err != nil || n < min || n > max {
				wrong(fmt.Sprintf("a whole number from %d to %d", min, max))
				return
			}
			set(n)
		}
		word := func(allowed []string, set func(string)) {
			v := strings.ToLower(value)
			for _, a := range allowed {
				if v == a {
					set(v)
					return
				}
			}
			wrong("one of " + strings.Join(allowed, ", "))
		}

		known := true
		switch name { // the same meaning under both prefixes
		case "ssl-redirect":
			flag(func(v bool) { o.redirect = &v })
		case "backend-protocol":
			switch v := strings.ToUpper(value); v {
			case "HTTP", "HTTPS":
				o.scheme, o.grpc = strings.ToLower(v), false
			case "GRPC":
				o.scheme, o.grpc = "h2c", true
			case "GRPCS":
				o.scheme, o.grpc = "h2", true
			default:
				refusals = append(refusals, fmt.Sprintf("%s: the protocol %s is not supported", key, value))
			}
		case "affinity":
			word([]string{"cookie", "off"}, func(v string) { o.sticky = &engineSticky{Mode: v} })
		case "use-regex":
			flag(func(v bool) { o.regex = v })
		case "rewrite-target":
			if value != "" && !strings.HasPrefix(value, "/") {
				wrong("a path that starts with /")
			} else {
				// "$2x" is group 2 and an x for nginx, but a group named "2x" for Go.
				o.rewrite = groupSign.ReplaceAllString(value, "$${$1}")
				if strings.Contains(value, "?") {
					warn("InvalidAnnotation", "%s: %q has a question mark. For this gateway it is a part of the path (%%3F), so the application gets no query from it.", key, value)
				}
			}
		default:
			known = false
		}
		if known {
			continue
		}
		if own {
			switch name {
			case "mode":
				word([]string{"off", "monitor", "block"}, func(v string) { o.settings["mode"] = v })
			case "level":
				word([]string{"basic", "standard", "strict"}, func(v string) { o.settings["policy"] = v })
			case "rate-limit":
				number(1, 1000000, func(n int) { limitRPS = n })
			case "rate-limit-burst":
				number(0, 1000000, func(n int) { burst = n })
			case "conn-limit":
				number(1, 1000000, func(n int) { o.settings["conn_limit"] = n })
			case "body-size":
				o.settings["body_limit"] = map[string]any{"max_body_size": value}
			case "allow-ips":
				o.allowIPs = closedList(value, key, warn)
			case "block-ips":
				o.blockIPs = addressList(value, key, warn)
			case "allow-countries":
				o.settings["geo_block"] = map[string]any{"mode": "allow", "countries": countryList(value)}
			case "block-countries":
				o.settings["geo_block"] = map[string]any{"mode": "block", "countries": countryList(value)}
			case "tls-min":
				word([]string{"1.1", "1.2", "1.3"}, func(v string) { o.settings["tls_min"] = v })
			case "backend-tls-verify":
				flag(func(v bool) { o.verify = v })
			case "backend-tls-name":
				o.serverName = value
			case "connect-timeout":
				number(1, 300, func(n int) { o.connectTimeout = n })
			case "response-timeout":
				number(0, 86400, func(n int) { o.timeout = &n })
			case "replace-prefix":
				if newPathProblem(&value, false) != "" {
					wrong("a path that starts with /, without . or .. as a folder, ? and #")
				} else {
					o.replacePrefix = &value
				}
			case "force-ssl-redirect":
				flag(func(v bool) { o.forceTLS = v })
			case "ignore-unsupported":
			default:
				if hasAnyPrefix(name, closesSomething) && !harmless[name] {
					refusals = append(refusals, key+" is not supported")
				} else {
					warn("UnknownAnnotation", "%s is not known and has no effect.", key)
				}
			}
			continue
		}
		switch name {
		case "force-ssl-redirect":
			flag(func(v bool) { o.forceTLS = v })
		case "whitelist-source-range", "allowlist-source-range":
			o.allowIPs = closedList(value, key, warn)
		case "denylist-source-range":
			o.blockIPs = addressList(value, key, warn)
		case "proxy-body-size":
			o.settings["body_limit"] = map[string]any{"max_body_size": value}
		case "proxy-connect-timeout":
			number(1, 300, func(n int) { o.connectTimeout = n })
		case "proxy-read-timeout":
			number(1, 86400, func(n int) { o.timeout = &n })
		case "proxy-ssl-verify":
			switch strings.ToLower(value) {
			case "on":
				o.verify = true
			case "off":
				o.verify = false
			default:
				wrong("on or off")
			}
		case "proxy-ssl-name":
			o.serverName = value
		case "server-alias":
			o.aliases = splitList(value)
		case "limit-rps":
			number(1, 1000000, func(n int) { limitRPS = n })
		case "limit-rpm":
			number(1, 1000000, func(n int) {
				o.settings["rate_rules"] = []any{map[string]any{
					"id": "limit-rpm", "name": "limit-rpm", "enabled": true, "path": "/", "path_match": "prefix",
					"key": "ip", "requests": n, "period": 60, "action": "block",
				}}
			})
		case "limit-connections":
			number(1, 1000000, func(n int) { o.settings["conn_limit"] = n })
		default:
			switch {
			case harmless[name] || name == "enable-global-auth" && strings.EqualFold(value, "false"):
			case strings.HasPrefix(name, "session-cookie-"):
				warn("UnsupportedAnnotation", "%s has no effect. The cookie is always __aerish_srv, for the whole host and until the browser is closed.", key)
			case hasAnyPrefix(name, closesSomething):
				refusals = append(refusals, key+" is not supported")
			default:
				warn("UnsupportedAnnotation", "%s is not supported and has no effect.", key)
			}
		}
		if name == "limit-burst-multiplier" {
			number(1, 1000, func(n int) { factor = n })
		}
	}
	if limitRPS > 0 {
		if burst < 0 {
			burst = limitRPS * factor
		}
		o.settings["rate_limit"] = map[string]any{"enabled": true, "rate": limitRPS, "burst": burst, "key": "ip"}
	}
	if o.rewrite != "" && o.replacePrefix != nil {
		warn("InvalidAnnotation", "rewrite-target and replace-prefix cannot be used together. replace-prefix is not used.")
		o.replacePrefix = nil
	}
	var unsupported []string
	o.canary = readCanary(canary, warn)
	o.auth, unsupported = readAuth(access, warn)
	o.cors = readCORS(access, warn)
	refusals = append(refusals, unsupported...)
	if o.auth != nil && o.auth.any && len(o.allowIPs) > 0 {
		refusals = append(refusals, "satisfy: any together with a list of allowed addresses is not supported, both are always needed")
	}
	o.close(refusals, strings.EqualFold(annotations[ownPrefix+"ignore-unsupported"], "true"), warn)
	return o
}

// close decides what happens when a protection cannot be given. ignore is for those this
// program does not have; a mistake in one that it has keeps the paths closed all the same.
func (o *ingressOptions) close(refusals []string, ignore bool, warn warnFunc) {
	var mistakes []string
	if o.auth != nil {
		mistakes = o.auth.mistakes
	}
	if ignore && len(refusals) > 0 {
		warn("UnsupportedAnnotation", "%s. The Ingress is served without it, because %signore-unsupported is set.", strings.Join(refusals, "; "), ownPrefix)
		refusals = nil
	}
	if len(refusals)+len(mistakes) == 0 {
		return
	}
	reason := strings.Join(append(slices.Clone(refusals), mistakes...), "; ")
	what, advice := "Its paths are answered with 503", ""
	if o.canary != nil {
		what = "This canary gets no visitors"
	}
	if len(mistakes) > 0 {
		advice += " Correct the annotation."
	}
	if len(refusals) > 0 {
		advice += fmt.Sprintf(" Remove what is not supported, or set %signore-unsupported to \"true\".", ownPrefix)
	}
	if !ignore || o.canary != nil {
		o.refuse = reason
	} else {
		what = "Nobody can open its paths" // the sign-in stays closed (signIn)
	}
	warn("NotServed", "%s. %s, because serving them without it could open what was closed.%s", reason, what, advice)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' })
}

func countryList(s string) []string { return splitList(strings.ToUpper(s)) }

func addressList(s, key string, warn warnFunc) []string {
	var out []string
	for _, item := range splitList(s) {
		if _, _, err := net.ParseCIDR(item); err != nil && net.ParseIP(item) == nil {
			warn("InvalidAnnotation", "%s: %q is not an address or a range such as 203.0.113.0/24. It is not used.", key, item)
			continue
		}
		out = append(out, item)
	}
	return out
}

// closedList is for "only these addresses". When nothing in it can be used, it lets nobody
// in: a typing mistake must not open the application to everybody.
func closedList(s, key string, warn warnFunc) []string {
	out := addressList(s, key, warn)
	if len(out) == 0 {
		if len(splitList(s)) == 0 {
			return nil
		}
		return []string{"none"}
	}
	return out
}
