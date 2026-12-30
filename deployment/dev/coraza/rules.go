// The Aerish rules: files with SecLang that every site gets on top of OWASP CRS, in this order.
//
//  1. aerish-managed-rules.conf     blocks requests for .git, .env, backups and known exploit paths
//  2. aerish-semantic-include.conf  asks libinjection for SQL injection and XSS
//  3. aerish-auth-exclusions.conf   keeps session cookies, tokens and passwords out of rules that take
//     them for attacks. It comes last, because it changes rules that have to be there already.
//
// Without the last file honest visitors with the session cookies of common frameworks are refused.
//
// A fourth file, aerish-vpatch.conf, has the virtual patches. It is read again when it changes and may
// be missing (vpatch.go).
//
// The three files are read once from AERISH_RULES_DIR (default /etc/aerish/rules), where
// deployment/local/waf is mounted or copied to. Without them many attacks pass that the Console
// promises to stop, and nothing would show it. So the engine does not start when one of them is
// missing (checkAerishRules), unless AERISH_RULES_OPTIONAL=true.
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	aerishRulesOnce  sync.Once
	aerishManaged    string // aerish-managed-rules.conf
	aerishSemantic   string // aerish-semantic-include.conf
	aerishExclusions string // aerish-auth-exclusions.conf without the lines in aerishSecrets
	aerishSecrets    []secretGroup
)

// checkAerishRules returns an error when a rule file cannot be read or is empty.
func checkAerishRules() error {
	dir := env("AERISH_RULES_DIR", "/etc/aerish/rules")
	for _, name := range []string{"aerish-managed-rules.conf", "aerish-semantic-include.conf", "aerish-auth-exclusions.conf"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil && len(strings.TrimSpace(string(b))) == 0 {
			err = fmt.Errorf("%s is empty", filepath.Join(dir, name))
		}
		if err != nil {
			return fmt.Errorf("the Aerish rules are missing: %w. Check that deployment/local/waf is there and can be read by the container", err)
		}
	}
	return nil
}

func loadAerishRules() {
	dir := env("AERISH_RULES_DIR", "/etc/aerish/rules")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			log.Printf("[aerish-coraza] aerish-rules: %s not mounted (%v) - skipping that layer", name, err)
			return ""
		}
		log.Printf("[aerish-coraza] aerish-rules: loaded %s (%d bytes)", name, len(b))
		return string(b)
	}
	aerishManaged = read("aerish-managed-rules.conf")
	// The files are shared with ModSecurity, which does not know the more exact operators and
	// t:base64DecodeText (base64text.go).
	aerishSemantic = strings.NewReplacer(`"@detectSQLi"`, `"@detectSQLiText"`, `"@detectXSS"`, `"@detectXSSContent"`,
		`t:base64Decode,`, `t:base64DecodeText,`).
		Replace(read("aerish-semantic-include.conf"))
	aerishExclusions, aerishSecrets = takeSecretNames(read("aerish-auth-exclusions.conf"))
}

// aerishSecretNames returns the names of secrets from the exclusions and from secretFields.
func aerishSecretNames() []secretGroup {
	aerishRulesOnce.Do(loadAerishRules)
	return aerishSecrets
}

// aerishRuleLines returns the (managed, semantic, exclusions) SecLang blocks to splice
// into a per-site WAF. Managed + semantic go right after the CRS include; exclusions go
// LAST (after per-site rule_exceptions), before SecRuleEngine.
func aerishRuleLines() (afterCRS []string, last []string) {
	aerishRulesOnce.Do(loadAerishRules)
	if aerishManaged != "" {
		afterCRS = append(afterCRS, aerishManaged)
	}
	if aerishSemantic != "" {
		afterCRS = append(afterCRS, aerishSemantic)
	}
	if aerishExclusions != "" {
		last = append(last, aerishExclusions)
	}
	return afterCRS, last
}
