// Aerish WAF engine: a reverse proxy with the Coraza WAF and the OWASP Core Rule Set.
// The Console writes the configuration (sites.json); this process reads it, serves the
// sites and reloads when it changes.
//
//	config.go, router.go, engine.go   sites.json, the routing table, loading it
//	server.go, handler.go             listeners, the order of the protection layers
//	control.go, status.go, validate.go   the control port and --validate
//	deadlines.go, errorpage.go        time limits, pages for visitors
//	clientaddr.go, proxyproto.go, tls.go, clientcert.go   who the visitor is
//	upstream.go, origins.go, origin_headers.go            the way to the origins
//	policy.go, pathrules.go, ...      the owner's own rules
//	directives.go, detect.go, ...     attack inspection
//	telemetry.go, events.go, stats.go what is recorded
//
// The environment variables are listed in README.md.
package main

import (
	"log"
	"os"
	"strconv"
	"time"
)

func main() {
	// Self-probe for the distroless container: Docker runs this binary against the
	// health listener of the already running process. Must not load any configuration.
	if on, healthURL := wantHealthcheck(os.Args); on {
		os.Exit(runHealthcheck(healthURL))
	}
	// The image has no shell and no sleep. Kubernetes runs this before it stops a pod.
	if on, n := wantWait(os.Args); on {
		time.Sleep(n)
		return
	}
	sitesPath := env("SITES_JSON", "/data/sites.json")
	defaultPolicy, engineOverride := policyEnv()

	// `--validate`: compile every site and exit with a code the Console can gate its
	// apply on, without opening a listener (validate.go).
	if on, path := wantValidate(os.Args, sitesPath); on {
		os.Exit(runValidate(os.Stdout, path, defaultPolicy, engineOverride, wantJSON(os.Args)))
	}

	if err := checkCRS(); err != nil {
		log.Fatalf("[aerish-coraza] not started: %v", err)
	}
	if err := checkAerishRules(); err != nil {
		if env("AERISH_RULES_OPTIONAL", "") != "true" {
			log.Fatalf("[aerish-coraza] not started: %v", err)
		}
		log.Printf("[aerish-coraza] WARNING, running with OWASP CRS only: %v", err)
	}

	reloadSecs, _ := strconv.Atoi(env("RELOAD_SECONDS", "5"))
	if reloadSecs < 1 {
		reloadSecs = 5
	}
	e := newEngine(sitesPath, defaultPolicy, engineOverride)
	defer e.close()
	go e.watch(time.Duration(reloadSecs) * time.Second)
	e.serve()
}
