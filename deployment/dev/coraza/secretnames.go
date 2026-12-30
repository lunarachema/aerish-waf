package main

// Names of fields, cookies and headers whose content is random: passwords, tokens, sessions.
// Some rules must leave them alone, because any mixture of signs looks like an attack sooner
// or later (aerish-auth-exclusions.conf and secretFields).
//
// Coraza can attach such names to the rules, but then it compares each value of each request
// with all of them, for each of 100 rules. That was more than half of the cost of a JSON
// body. So they are looked up once per request, and only those that the request has are taken
// out of the rules, with the same effect (secretnames_test.go compares both).

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// secretFields are fields whose content is any mixture of signs: passwords and tokens
// against forged forms. The word lists of SQL and HTML rules do not look at them, in forms
// and in JSON. Two rules of their own do, which need a working injection.
var secretFields = []string{
	"password", "passwd", "pwd", "pass", "passphrase", "current_?password", "old_?password", "new_?password", "password[12]",
	"password_?confirmation", "confirm_?password", "repeat_?password", "retype_?password", "kata_?sandi",
	"csrf_?token", "_?csrf", "authenticity_token", "__RequestVerificationToken", "_token", "csrfmiddlewaretoken",
}

// secretFieldKey is the expression for their names, as it stands behind ARGS: in a rule.
var secretFieldKey = `/(?i)^(?:json\.)?(?:.*[._\[])?(?:` + strings.Join(secretFields, "|") + `)\]?$/`

// randomFields are the same and more names. A text without a blank in them is a password that a
// program made up, see spareRandom.
var randomFields = append([]string{
	// confirmPassword, password_repeat, password-new, newpassword1, ctl00$txtPassword
	`\w*passw(?:or)?d(?:[_-]?(?:\d|repeat|confirm|confirmation|again|retype|verify|check|new|old|current|baru|lama|ulang|konfirmasi))?`,
	`(?:user|login|txt|new|old|confirm|re|my)?(?:pass|pwd)\d?`, `pass\d-text`, "passcode", "(?:wp)?retype",
	`\w*sandi(?:_?(?:baru|lama|ulang|konfirmasi))?`, "(?:client|app|api|consumer|webhook)?_?secret",
}, secretFields...)

var randomFieldKey = `/(?i)^(?:json\.)?(?:.*[._\[$-])?(?:` + strings.Join(randomFields, "|") + `)\]?$/`

var (
	randomField = newQuickExpr(strings.Trim(randomFieldKey, "/"))
	secretField = newQuickExpr(strings.Trim(secretFieldKey, "/"))
)

// guessesAtCommands are rules that see a command or an encoding in two or three signs: $@, ~5,
// {a,b}, %0C. At policy standard they refused 3 to 8 of 100 passwords with many signs.
var guessesAtCommands = []int{920230, 920270, 920271, 932190, 932200, 932232, 932238, 932240, 932270, 932271, 932281, 932331, 932340, 932350, 933161, 933190}

// secretFieldTag is on the rules that are meant for exactly these fields.
const secretFieldTag = "aerish-secret-field"

// secretGroup is a set of names that the rules with one of the tags must not look at.
type secretGroup struct {
	variable variables.RuleVariable
	tags     []string
	expr     string
	re       *regexp.Regexp
	dfa      *rxDFA // answers faster than re; nil = none
}

var secretTarget = regexp.MustCompile(`(?m)^[ \t]*SecRuleUpdateTargetByTag[ \t]+"?([\w/-]+)"?[ \t]+"!(ARGS|REQUEST_COOKIES|REQUEST_HEADERS):([^"\s]+)"[ \t]*$`)

// takeSecretNames takes the names out of the text of a rule file. A line that it does not
// understand stays there for Coraza, which costs time but works as well.
func takeSecretNames(text string) (rest string, groups []secretGroup) {
	type list struct{ variable, tag string }
	exprs := map[list][]string{}
	var order []list
	add := func(l list, key string) bool {
		expr, ok := keyExpression(key)
		if !ok {
			return false
		}
		if exprs[l] == nil {
			order = append(order, l)
		}
		exprs[l] = append(exprs[l], expr)
		return true
	}
	add(list{"ARGS", "attack-sqli"}, secretFieldKey)
	add(list{"ARGS", "attack-xss"}, secretFieldKey)
	rest = secretTarget.ReplaceAllStringFunc(text, func(line string) string {
		m := secretTarget.FindStringSubmatch(line)
		if add(list{m[2], m[1]}, m[3]) {
			return ""
		}
		return line
	})
	for _, l := range order {
		variable, _ := variables.Parse(l.variable)
		expr := "(?s)(?:" + strings.Join(exprs[l], "|") + ")"
		same := slices.IndexFunc(groups, func(g secretGroup) bool { return g.variable == variable && g.expr == expr })
		if same >= 0 { // the rules for SQL and HTML have the same list
			groups[same].tags = append(groups[same].tags, l.tag)
			continue
		}
		groups = append(groups, secretGroup{variable, []string{l.tag}, expr, regexp.MustCompile(expr), newRxDFA(expr, false)})
	}
	return rest, groups
}

// keyExpression turns the key of a target into an expression for a name in lower case, like
// Coraza does: names are the same in upper and lower case.
func keyExpression(key string) (string, bool) {
	inner, isRegexp := strings.CutPrefix(key, "/")
	if !isRegexp {
		return "^" + regexp.QuoteMeta(lowerKey(key)) + "$", !strings.ContainsAny(key, `|,'/`)
	}
	inner, closed := strings.CutSuffix(inner, "/")
	if !closed || strings.ContainsAny(inner, `'/`) || matchesArbitraryBytes(inner) {
		return "", false
	}
	if inner != lowerKey(inner) {
		inner = "(?i)" + inner
	}
	_, err := syntax.Parse(inner, syntax.Perl)
	return "(?:" + inner + ")", err == nil
}

// lowerKey is how Coraza compares names (ToLower in its internal/strings).
func lowerKey(s string) string {
	if utf8.ValidString(s) {
		return strings.ToLower(s)
	}
	b := []byte(s)
	for i := range b {
		b[i] = lowerByte(b[i])
	}
	return string(b)
}

// nameOfSession: does the name of a variable stand for a cookie that the rules for SQL and HTML
// must not look at, or for the header Authorization?
func nameOfSession(variable string) bool {
	kind, name, _ := strings.Cut(variable, ":")
	if kind != "REQUEST_COOKIES" {
		return kind == "REQUEST_HEADERS"
	}
	return slices.ContainsFunc(aerishSecretNames(), func(g secretGroup) bool {
		return g.variable == variables.RequestCookies && slices.Contains(g.tags, "attack-sqli") && g.has(name)
	})
}

func (g *secretGroup) has(name string) bool {
	name = lowerKey(name)
	if g.dfa != nil {
		if matched, ok := g.dfa.match(name); ok {
			return matched
		}
	}
	return g.re.MatchString(name)
}

// ---- The rules of a site -----------------------------------------------------------------

// siteWAF is the compiled rules of a site. It knows which of them have to leave secrets alone.
type siteWAF struct {
	coraza.WAF
	groups  []secretGroup
	rules   [][]int    // of each group
	words   []int      // the rules for SQL and HTML, see spareRandom
	guesses []int      // see guessesAtCommands
	quick   quickRules // which values can set off no rule (quickrules.go)

	patches *patchFields // which values the virtual patches have to see alone (vpatchfields.go)
}

func newSiteWAF(config coraza.WAFConfig) (*siteWAF, error) {
	w := &siteWAF{groups: aerishSecretNames(), guesses: guessesAtCommands}
	w.rules = make([][]int, len(w.groups))
	var err error
	w.WAF, err = coraza.NewWAF(experimental.WAFConfigWithRuleObserver(config, w.learn))
	w.quick.prepare()
	return w, err
}

// learn is called by Coraza for each rule that it compiled.
func (w *siteWAF) learn(rule types.RuleMetadata) {
	tags := rule.Tags()
	if !slices.Contains(tags, patchTag) { // see wantedByPatch, which also reads the later parts of a chain
		w.quick.learn(rule)
	}
	if rule.ID() == 0 || slices.Contains(tags, secretFieldTag) {
		return
	}
	if (slices.Contains(tags, "attack-sqli") || slices.Contains(tags, "attack-xss")) && !strings.Contains(rule.Raw(), "t:base64Decode") {
		w.words = append(w.words, rule.ID())
	}
	for i, g := range w.groups {
		if slices.ContainsFunc(g.tags, func(tag string) bool { return slices.Contains(tags, tag) }) {
			w.rules[i] = append(w.rules[i], rule.ID())
		}
	}
}

// Close lets the expressions go that no other site uses.
func (w *siteWAF) Close() error {
	if c, ok := w.WAF.(experimental.WAFCloser); ok {
		return c.Close()
	}
	return nil
}

// ---- One request -------------------------------------------------------------------------

// mostSecretNames: a request with more different names gets the expression for all of them
// instead. Otherwise 300 passwords in one form would cost more than what this file saves.
const mostSecretNames = 16

// spareSecrets takes the names that are secret out of the rules for this request.
func (w *siteWAF) spareSecrets(tx types.Transaction, variable variables.RuleVariable, names []string) {
	remover, ok := tx.(ruleRemover)
	if !ok || len(names) == 0 {
		return
	}
	for i := range w.groups {
		g := &w.groups[i]
		if g.variable != variable {
			continue
		}
		var found []string
		for _, name := range names {
			// An empty name would stand for every name.
			if name != "" && g.has(name) && !slices.Contains(found, name) {
				if found = append(found, name); len(found) > mostSecretNames {
					break
				}
			}
		}
		for _, id := range w.rules[i] {
			if len(found) > mostSecretNames {
				remover.RemoveRuleTargetByID(id, variable, "", g.re)
				continue
			}
			for _, name := range found {
				remover.RemoveRuleTargetByID(id, variable, name, nil)
			}
		}
	}
}

// spareRandom is for passwords with random signs, such as x$@y and w~5{a,b}. Rules that guess do
// not look at them, and those for SQL and HTML leave more names alone. The rules in
// secretFieldLines need a whole attack. Nearly every one has a blank or a comment in it, and with
// that all rules stay. all has every argument, because a rule is told only the name.
func (w *siteWAF) spareRandom(tx types.Transaction, all []field) {
	remover, ok := tx.(ruleRemover)
	if !ok {
		return
	}
	var random, spaced, doubtful, guessed []string
	for _, f := range all {
		name := lowerKey(f.name)
		if name == "" || !randomField.matches(name) {
			continue
		}
		// What can be code gets every rule, also in a field called password.
		code := codeAfterQuote(f.value) != noBreakOut || maybeCommand(f.value)
		if code || notRandom.matches(f.value) {
			doubtful = append(doubtful, name)
			if code || guessedSQL.matches(f.value) {
				guessed = append(guessed, name)
			}
		}
		if hasBlank.matches(f.value) {
			spaced = append(spaced, name)
		} else if len(random) < mostSecretNames && !slices.Contains(random, name) {
			random = append(random, name)
		}
	}
	for _, name := range random {
		if slices.Contains(spaced, name) {
			continue
		}
		if !slices.Contains(guessed, name) {
			for _, id := range w.guesses {
				remover.RemoveRuleTargetByID(id, variables.Args, name, nil)
			}
		}
		if !secretField.matches(name) && !slices.Contains(doubtful, name) {
			for _, id := range w.words {
				remover.RemoveRuleTargetByID(id, variables.Args, name, nil)
			}
		}
	}
}

// hasBlank also finds what may become a blank when the application decodes once more. The rare ones
// only count behind a quote.
var hasBlank = newQuickExpr("(?is)[\\s\\x0b\\x{a0}]|/\\*.*\\*/|%(?:20|25|2b|09|0[ad])|(?:['\"`]|%2[27]|%60).*%(?:0[bc]|a0)")

// notRandom: SQL and scripts that need no blank. x'-email--  x"or"1  1=1  a::int  sleep(5)
// window["alert"](1). A program that makes up passwords hardly ever writes one of these.
var notRandom = newQuickExpr("(?i)['\"`]\\W?\\w*\\W?(?:--|#$)|['\"`](?:or|x?or|and|collate|like|\\|\\||&&)\\\\?['\"`]|\\d['\"]?[=<>!]{1,3}['\"]?\\d+$" +
	`|^\W*(?:i?if|coalesce|nullif|greatest|least|elt|field|exists)\([^()]*[=<>,]|::(?:int|text|bigint|numeric|jsonb?)\b|\b(?:sleep|benchmark|database|load_file|lo_get|pg_sleep|current_user|extractvalue|updatexml|name_const|group_concat|substr(?:ing)?|unhex|xmltype|openrowset|utl_http)\b` +
	`|\b(?:window|document|self|alert|prompt|confirm|eval|atob|btoa|reflect)\b[.(\[)]|javascript|\bon\w{4,}\W?=|\b(?:alert|prompt|confirm|eval|fetch|open|import|settimeout|setinterval)(?:\?\.\(|` + "`" + `)|\b(?:fetch|import|settimeout|setinterval|xmlhttprequest)\(|\\(?:u00|x)[4-7][0-9a-f]|\\u\{`)

// guessedSQL: rules for PHP and shells are what finds  or(pi())#  and  ^'0”a  outside of quotes.
var guessedSQL = newQuickExpr(`\w\([^()]*\)|''|""`)

// commandInSecret needs no blank: x;id  x|i\d  {cat,/etc/passwd}  $(id)  `w$1hoami`
func commandInSecret(v string) bool {
	if passphrase.matches(v) {
		v = commandInEnglish.ReplaceAllLiteralString(v, "word")
	}
	plain := shellFillers.Replace(v)
	if certainCommand(plain) || wholeCommand.matches(plain) || strings.Contains(v, "$'") && codedLetters.matches(v) {
		return true
	}
	if !strings.ContainsAny(plain, `$'"`) {
		return false
	}
	bare := bareCommand(plain)
	return bare != plain && (certainCommand(bare) || wholeCommand.matches(bare) || strings.Contains(plain, "$") && wholeCommand.matches(";"+bare))
}

// bareCommand is what a shell makes of it.
func bareCommand(plain string) string {
	return emptyInShell.ReplaceAllString(blankInShell.ReplaceAllLiteralString(plain, " "), "")
}

// maybeCommand: the rules that guess have to look at it. x;date  x&mo”unt|  $('last')  ;$env:Path
// ;Get-Process  and code of PHP, Python and Node.js. A program hardly ever makes up one of these.
// A|w stays a password: w only shows who is logged in.
func maybeCommand(v string) bool {
	if !strings.ContainsAny(v, ";|&\n`(%") {
		return false
	}
	plain := shellFillers.Replace(v)
	return quietCommand.matches(plain) || strings.ContainsAny(plain, `$'"`) && quietCommand.matches(bareCommand(plain))
}

var quietCommand = newQuickExpr(`(?i)(?:[;|&\n` + "`" + `]|\$\()[\s!({]*(?:/[\w/.?*]*/)?(?:date|last|lastlog|mount|df|du|free|who|env|users|groups|finger|set|export|jobs|alias|history|tty|arch|lsof|lsblk|dmesg|nproc|halt|shutdown|reboot|dir|ver|vol|systeminfo|tasklist|ipconfig|calc|notepad)\s*(?:$|[;|&<>)` + "`" + `},#])|` +
	`[;|&]\s*w\s*[;|&#]|(?:&&|\|\||;|^\W)w$|[$<>]\(\s*[\w./=,-]+[\s;)]|;\s*\$\w+:\w|\]::\w|;\s*(?:get|set|new|start|stop|remove|invoke|test|add|out|resolve)-[a-z]{3}|%00|__\w+__|\b(?:system|exec|passthru|popen|shell_exec|proc_open|assert|phpinfo|require|execsync)\(`)

// passphrase: "stone; tiger; shutdown; river" are four words, not a command.
var (
	passphrase       = newQuickExpr(`^[A-Za-z]{2,}(?:\s*[;|&]\s*[A-Za-z]{2,}){2,}[\d\s!?.#]*$`)
	commandInEnglish = regexp.MustCompile(`\b(?:who|shutdown|halt|reboot|env)\b`)
)

// codedLetters is id for bash: $'\x69\x64'
var codedLetters = newQuickExpr(`(?i)\$'(?:\\(?:x[0-9a-f]{1,2}|[0-7]{1,3}|u00[0-9a-f]{2})){2}`)

// shellFillers mean nothing to a shell: c\at and c$@at are cat.
var shellFillers = strings.NewReplacer("$''", "", `$""`, "", "''", "", `""`, "", "``", "", `\`, "", "$@", "", "$*", "", "$!", "", "$?", "", "$-", "", "$_", "", "$$", "", "$()", "", "<()", "", ">()", "")

// emptyInShell: variables that a shell does not know, and quotes: c$1at  c${x}at  /bin$x/cat  c'a't
var (
	emptyInShell = regexp.MustCompile(`\$(?:[\d#]|\{[^{}]*\}|[A-Za-z_]\w*)|['"]`)
	blankInShell = regexp.MustCompile(`\$(?:IFS\b|\{IFS[^{}]*\})`)
)

var wholeCommand = newQuickExpr("(?:[;|&\n`]|\\$\\(|\\{,*[$'\"]*)[\\s!({]*(?:/[\\w/.?*]*/)?(?:id|ls|ps|whoami|uname|pwd|who|hostname|ifconfig|netstat|env|printenv|reboot|poweroff|halt|shutdown|uptime)['\"]?\\s*(?:$|[;|&)`,}])|" +
	`\{,*(?:/[\w/.?*]*/)?(?:` + knownCommands + `),[^\s,]|\{,*/[\w/.?*]*,|[<;|&,=\s]/\w*[?*][\w?*]*/[\w?*]|` +
	// ;sh<x  ;/usr/bin/?d  a=i;b=d;$a$b
	"(?:[;|&\n`]|\\$\\()[\\s!({]*(?:/[\\w/.?*]*/)?(?:" + knownCommands + `)(?:<>|[<>])[^\s<>=]|[;|&(!{\n]\s*/(?:\w+/)*s?bin/[^\s;|&]*[?*\[]|` +
	`(?:^|[;|&(\n])\w+=[^;|&\n]*[;&\n](?:[^$]*[;|&(\n])?\$\{?\w`)

// spareSecrets has to run after the headers were given to tx and before the first rule.
func (in *inspection) spareSecrets(tx types.Transaction) {
	w, ok := in.waf.(*siteWAF)
	state, readable := tx.(plugintypes.TransactionState)
	if !ok || !readable {
		return
	}
	keys := func(all []types.MatchData) []string {
		names := make([]string, len(all))
		for i, m := range all {
			names[i] = m.Key()
		}
		return names
	}
	if len(in.r.Header["Cookie"]) > 0 {
		w.spareSecrets(tx, variables.RequestCookies, keys(state.Variables().RequestCookies().FindAll()))
	}
	if in.r.URL.RawQuery != "" {
		w.spareSecrets(tx, variables.Args, keys(state.Variables().ArgsGet().FindAll()))
	}
	headers := make([]string, 0, len(in.r.Header)+1)
	for name := range in.r.Header {
		headers = append(headers, name)
	}
	w.spareSecrets(tx, variables.RequestHeaders, append(headers, "Host"))
}

// joinSilent has to run after readHeaders.
func (in *inspection) joinSilent(tx types.Transaction, b *fieldBatch) {
	w, ok := in.waf.(*siteWAF)
	state, readable := tx.(plugintypes.TransactionState)
	if !ok || !readable || len(b.plain) == 0 {
		return
	}
	var others []string
	for _, m := range state.Variables().ArgsGet().FindAll() {
		others = append(others, m.Key())
	}
	w.joinSilent(b, others)
}

// spareSecretFields does the same for the names in a body, before its rules run.
func (in *inspection) spareSecretFields(tx types.Transaction, b *fieldBatch) {
	w, ok := in.waf.(*siteWAF)
	if !ok {
		return
	}
	names := make([]string, 0, len(b.args))
	for _, a := range b.args {
		names = append(names, a.name)
	}
	form := formFields(b)
	for _, a := range form {
		names = append(names, a.name)
	}
	w.spareSecrets(tx, variables.Args, names)
	if state, readable := tx.(plugintypes.TransactionState); readable && in.r.URL.RawQuery != "" {
		for _, m := range state.Variables().ArgsGet().FindAll() {
			form = append(form, field{m.Key(), m.Value()})
		}
	}
	w.spareRandom(tx, append(form, b.args...))
	sparePushedFiles(tx, b.args)
}

// formFields returns the fields of a form that Coraza reads itself, as Coraza reads them.
func formFields(b *fieldBatch) []field {
	if len(b.form) == 0 || b.xml {
		return nil
	}
	var fields []field
	plain := func(s string) string { return decodePercent(strings.ReplaceAll(s, "+", " "), false) } // Coraza knows no %uXXXX here
	for pair := range strings.SplitSeq(string(b.form), "&") {
		name, value, _ := strings.Cut(pair, "=")
		fields = append(fields, field{plain(name), plain(value)})
	}
	return fields
}
