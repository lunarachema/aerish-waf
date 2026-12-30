package main

// Settings of the controller, all from the environment. The Helm chart sets them.

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
)

type config struct {
	namespace string // of this pod
	pod       string

	className      string // for the old annotation kubernetes.io/ingress.class
	controllerName string // spec.controller of our IngressClass
	withoutClass   bool   // also serve Ingresses that name no class

	gatewayAPI        bool   // serve the Gateway API when the cluster has it
	gatewayController string // spec.controllerName of our GatewayClass
	httpPort          int    // as visitors see them; listeners can use no others
	httpsPort         int
	namespaces        []string
	options           options

	keysSecret    string
	cacheSecret   string
	defaultCert   types.NamespacedName // empty = self-signed
	leaseName     string
	consoleURL    string // empty = no Console
	engineURL     string
	settingsFile  string // engine-settings without a Console
	dataDir       string
	certsDir      string
	seedDir       string // files that are used when the Console has none
	listen        string
	publishName   types.NamespacedName // Service whose address the Ingresses get
	publishFixed  []string
	publishNodes  string // label selector of the gateway pods: the addresses of their nodes
	consolePeriod time.Duration
}

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func envFlag(name string, fallback bool) (bool, error) {
	switch v := strings.ToLower(env(name, "")); v {
	case "":
		return fallback, nil
	case "true", "false":
		return v == "true", nil
	default:
		return false, fmt.Errorf("%s: %q is not true or false", name, v)
	}
}

func objectName(value, namespace string) types.NamespacedName {
	if value == "" {
		return types.NamespacedName{}
	}
	if ns, name, ok := strings.Cut(value, "/"); ok {
		return types.NamespacedName{Namespace: ns, Name: name}
	}
	return types.NamespacedName{Namespace: namespace, Name: value}
}

func readConfig() (config, error) {
	c := config{
		namespace: env("POD_NAMESPACE", ""), pod: env("POD_NAME", ""),
		className: env("INGRESS_CLASS", "aerish"), controllerName: env("CONTROLLER_NAME", groupName+"/ingress-controller"),
		namespaces: splitList(env("WATCH_NAMESPACES", "")),
		keysSecret: env("KEYS_SECRET", "aerish-waf-keys"), cacheSecret: env("CONSOLE_CACHE_SECRET", ""),
		leaseName:  env("LEASE_NAME", "aerish-waf-leader"),
		consoleURL: strings.TrimRight(env("CONSOLE_URL", ""), "/"), engineURL: env("ENGINE_URL", "http://127.0.0.1:18081"),
		settingsFile: env("ENGINE_SETTINGS_FILE", ""),
		dataDir:      env("DATA_DIR", "/data"), certsDir: env("CERTS_DIR", "/etc/aerish/certs"), seedDir: env("SEED_DIR", "/etc/aerish/seed"),
		listen: env("LISTEN", ":18082"), publishFixed: splitList(env("PUBLISH_ADDRESS", "")), publishNodes: env("PUBLISH_NODES_OF", ""),
		consolePeriod: 25 * time.Second,
	}
	if c.namespace == "" || c.pod == "" {
		return c, fmt.Errorf("POD_NAMESPACE and POD_NAME must be set")
	}
	c.defaultCert = objectName(env("DEFAULT_TLS_SECRET", ""), c.namespace)
	c.publishName = objectName(env("PUBLISH_SERVICE", ""), c.namespace)
	var err error
	for _, f := range []struct {
		name string
		to   *bool
		or   bool
	}{
		{"WATCH_WITHOUT_CLASS", &c.withoutClass, false},
		{"CROSS_NAMESPACE_HOSTS", &c.options.crossNamespace, true},
		{"ALLOW_EXTERNAL_NAME", &c.options.externalNames, false},
		{"GATEWAY_API", &c.gatewayAPI, true},
	} {
		if *f.to, err = envFlag(f.name, f.or); err != nil {
			return c, err
		}
	}
	c.gatewayController = env("GATEWAY_CONTROLLER_NAME", groupName+"/gateway-controller")
	for name, port := range map[string]*int{"GATEWAY_HTTP_PORT": &c.httpPort, "GATEWAY_HTTPS_PORT": &c.httpsPort} {
		usual := map[string]string{"GATEWAY_HTTP_PORT": "80", "GATEWAY_HTTPS_PORT": "443"}[name]
		if *port, err = strconv.Atoi(env(name, usual)); err != nil || *port < 1 || *port > 65535 {
			return c, fmt.Errorf("%s: %q is not a port", name, env(name, usual))
		}
	}
	if c.httpPort == c.httpsPort {
		return c, fmt.Errorf("GATEWAY_HTTP_PORT and GATEWAY_HTTPS_PORT must be different")
	}
	if raw := env("SITE_DEFAULTS", ""); raw != "" {
		if err := json.Unmarshal([]byte(raw), &c.options.defaults); err != nil {
			return c, fmt.Errorf("SITE_DEFAULTS: %w", err)
		}
		if dropped := withoutStructural(c.options.defaults); len(dropped) > 0 {
			ctrl.Log.Info("these settings have no effect in controller.siteDefaults, because an Ingress or route decides them", "settings", dropped)
		}
	}
	return c, nil
}
