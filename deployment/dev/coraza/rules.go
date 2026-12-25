// Aerish WAF - Coraza data plane: parity with the nginx path's SecLang customizations.
//
// The nginx+ModSecurity WAF loads three Aerish-authored SecLang files on top of OWASP
// CRS. To make the Coraza engine reach DECISION PARITY (so a shadow diff against nginx
// has no divergences), each per-site Coraza WAF includes the same three, in the same
// order the nginx rules-chain loads them:
//
//  1. aerish-managed-rules.conf     (zzx-*) - block .git/.env/exploit-path exposure
//  2. aerish-semantic-include.conf  (zzy-*) - libinjection SQLi/XSS high-confidence layer
//  3. aerish-auth-exclusions.conf   (zzz1-*) - credential/session FP exclusions
//     (must load LAST: SecRuleUpdateTargetByTag
//     edits rules that must already be registered)
//
// Without the exclusions Coraza would OVER-BLOCK real framework session cookies (the exact
// NextAuth __Secure-next-auth.session-token / 942440 false positive nginx already fixed);
// without the managed rules Coraza would MISS the .git/.env blocks nginx makes.
//
// Files are read ONCE from AERISH_RULES_DIR (default /etc/aerish/rules, bind-mounted from
// deployment/local/waf). Without them many attacks pass that the Console promises to stop,
// and nothing would show it. So the engine does not start when one of them is missing
// (checkAerishRules), unless AERISH_RULES_OPTIONAL=true.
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
	aerishExclusions string // aerish-auth-exclusions.conf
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
	aerishExclusions = read("aerish-auth-exclusions.conf")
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
