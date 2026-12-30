package main

// CRS rules that stop ordinary Indonesian business traffic, made more exact.
//
// At policy "standard" one match of nearly any CRS rule is enough to refuse a request, and
// many rules of paranoia level 2 match single characters: a name like Ma'ruf, "stok < 5",
// {{nama}} in a message template, <b> in an editor. Switching them off would let attacks
// through, so they stay and get a second question: does the same value also look like an
// attack of that kind (evidence.go)? Only the operator of these rules is replaced, in the
// text of the rule files before Coraza reads them. Numbers, targets, scores and
// exceptions stay those of CRS.

import (
	"bytes"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"

	"aerish.com/coraza-waf/crs"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// tunedRules: the operator that replaces @rx, @detectSQLi or @detectXSS in a rule.
var tunedRules = map[string][]int{
	"@rxSQL": {942120, 942131, 942150, 942170, 942180, 942190, 942200, 942210, 942230, 942260, 942270, 942300, 942310,
		942330, 942340, 942350, 942361, 942362, 942370, 942380, 942390, 942400, 942410, 942440, 942450, 942470, 942480,
		942490, 942510, 942511, 942520, 942521, 942522, 942530, 942550},
	"@rxSQLHeader":    {942152}, // the same for Referer and User-Agent
	"@rxShell":        {932130, 932190, 932200, 932220, 932237, 932238, 932240, 932250, 932331, 932340, 932350},
	"@rxReferer":      {932205, 932206, 932207},
	"@rxBraces":       {932280, 932281},
	"@rxWindows":      {932125, 932140, 932371, 932380},
	"@rxMarkup":       {941150, 941160, 941320, 941340},
	"@rxScript":       {941380},
	"@rxString":       {941330},
	"@rxCalls":        {941390},
	"@rxInside":       {933135},
	"@rxAny":          {942420, 942430, 942431, 942432, 942460},
	"@rxURL":          {931130},
	"@rxDirect":       {932260},
	"@rxOutsideLinks": {942130},
	// These also match what the function in wellKnown finds.
	"@rxWindowsOrKnown": {932370},
	"@rxShellOrKnown":   {932230},
	"@rxNoSQLOrScript":  {942290},
	"@rxTwice":          {920230},

	"@detectSQLiText":   {942100},
	"@detectXSSContent": {941100},
}

// tunedTexts: replacements inside one rule.
var tunedTexts = []struct {
	id       int
	old, new string
}{
	{920120, `[^\"';=\x5c])*$`, `[^\";=\x5c])*$`}, // an apostrophe in a file name
	{920121, `['\";=\x5c]`, `[\";=\x5c]`},
	{941181, `"@contains `, `"@rxMarkup `},
	// Strict allows only ASCII without line breaks: no text in several lines, no accents, no
	// emoji. In arguments 920270 and 920271 still refuse control characters.
	{920272, "|ARGS|ARGS_NAMES|REQUEST_BODY ", "|ARGS_NAMES "},
	{934110, `"@pmFromFile `, `"@addressFromFile `},
	{933150, `"@pmFromFile `, `"@functionFromFile `},
	{932160, `"@pmFromFile `, `"@shellWordFromFile `},
	// Only the name of the header, not what stands in it: name="1_$ACTION_1:0" (Next.js).
	{922130, `[^\x21-\x7E][\x21-\x39\x3B-\x7E]*:`, `^[^:]*[^\x21-\x7E:][^:]*:`},
	// {"sessionId":4711} is the number of anything. PHPSESSID and the like stay, also in JSON.
	{943110, `s(?:(?:ession[\-_]?|ails\.s)id|hiny-token)`, `s(?:ails\.sid|hiny-token)`},
	{943110, `koa[\.:]sess)$`, `koa[\.:]sess)$|^session[\-_]?id$`},
	{943120, `(?:asp(?:\.net_)?session|session[\-_]?)id`, `asp(?:\.net_)?sessionid`},
	{943120, `onnect\.sid))$`, `onnect\.sid))$|^session[\-_]?id$`},
	{941180, ` <!-- <![cdata[`, ` <![cdata[`}, // every block of the WordPress editor starts with <!--
	{930120, `"@pmFromFile `, `"@secretFile `},
	{930121, `"@pmFromFile `, `"@secretFile `},
	{930130, `"@pmFromFile `, `"@secretFile `},
	// {id,slug} in an address; the other command rules read addresses too, with evidence.
	// Content-Type: application/json;odata=verbose of SharePoint, and profile= of JSON:API
	{920470, `|start(?:-info)?|`, `|start(?:-info)?|odata(?:\.\w+)?|ieee754compatible|profile|`},
	{932239, `SecRule REQUEST_FILENAME|`, `SecRule `},
	{932239, `"@rx `, `"@rxProgram `}, // User-Agent: node
	// console.log only writes a line for developers, and teachers of programming send it.
	{934100, `cons(?:tructor:constructor|ole(?:\.(?:(?:debu|lo)g|error|info|trace|warn)(?:\.call)?\(|\[[\"'` + "`" + `](?:(?:debu|lo)g|error|info|trace|warn)[\"'` + "`" + `]\]))`, `constructor:constructor`},
	// Forms of Laravel, Rails and others name PUT, PATCH and DELETE in this field. A method
	// that the site does not accept (crs_allowed_methods) is still refused.
	{920650, `REQUEST_METHOD "!@streq %{ARGS._method}" \
        "t:none,t:lowercase,`, `ARGS:_method "!@within %{tx.allowed_methods}" \
        "t:none,t:urlDecodeUni,t:uppercase,`},
	// What CRS 4.7 still refused and 4.25 lets through: line breaks and calls that were encoded
	// twice, "<?exec(", an old header for the Range attack, "& for" and "& if" of Windows, two
	// functions of SQLite, a command as the last word of a header, and Java classes in a cookie,
	// which counted twice at policy "basic".
	{921151, `t:none,`, `t:none,t:urlDecodeUni,`},
	{933100, `"@rx (?i)<\?(?:php[`, `"@rx (?i)<\?(?:[@$_a-z][^<>?(]*\(|php[`},
	{933160, `\)?[\s\x0b]*\([^\)]*\)"`, `\)?[\s\x0b]*(?:\([^\)]*\)|%28.*%29)"`},
	{933150, `"@pm ( )"`, `"@rx [()|]|%28"`},
	{920660, `severity:'WARNING'`, `severity:'CRITICAL'`},
	{920660, `%{tx.warning_anomaly_score}`, `%{tx.critical_anomaly_score}`},
	{932380, `(?:a[\"\^]*(?:s[\"\^]*s[\"\^]*o[\"\^]*c|`,
		`(?:f[\"\^]*o[\"\^]*r|i[\"\^]*f|v[\"\^]*o[\"\^]*l|w[\"\^]*h[\"\^]*e[\"\^]*r[\"\^]*e|a[\"\^]*(?:s[\"\^]*s[\"\^]*o[\"\^]*c|`},
	{942151, `"@rx (?i)\b(?:a(?:dd`, `"@rx (?i)\b(?:elt|likelihood|unlikely|a(?:dd`},
	{932239, crsDelimiter, `(?:[\s\x0b&\),<>\|]|$)`},                                 // User-Agent: Mozilla/5.0;id
	{932260, crsDelimiter, "(?:[\\s\\x0b&\\),<>\\|$;`]|%(?:0[ad]|2[046]|3b|60|7c))"}, // uname$u -a, also encoded in a cookie
	{944100, `|!REQUEST_HEADERS:Cookie`, ``},
	{944110, `|!REQUEST_HEADERS:Cookie`, ``},
	{944120, `|!REQUEST_HEADERS:Cookie`, ``},
	{944130, `|!REQUEST_HEADERS:Cookie`, ``},
	{944150, `|!REQUEST_HEADERS:Cookie`, ``},
}

// tunedLists: words that CRS 4.7 still had in a list of 4.25. The others that are gone, for
// example printf and mkdir, belong to lessons in programming; 933160 still finds their calls.
var tunedLists = map[string]string{
	// Only as a call or the name of one: "(unserialized)" is a word of a text.
	"php-function-names-933150.data": "phpinfo\nunserialize(\nunserialize (\nunserialize%\nunserialize/*\nunserialize'\nunserialize\"\n",
}

// confirmedBy: what an operator asks besides its expression.
var confirmedBy = map[string]func(string) bool{
	"rxSQL": sqlEvidence, "rxShell": shellEvidence, "rxReferer": refererEvidence, "rxSQLHeader": headerEvidence, "rxWindows": windowsEvidence, "rxMarkup": markupEvidence,
	"rxScript": scriptEvidence, "rxString": stringEvidence, "rxCalls": callEvidence, "rxInside": insideEvidence, "rxBraces": braceEvidence, "rxURL": includeEvidence, "rxDirect": directEvidence, "rxTwice": encodedTwice,
	"rxWindowsOrKnown": windowsEvidence, "rxShellOrKnown": shellEvidence, "rxNoSQLOrScript": noSQLEvidence,
	"rxOutsideLinks": func(string) bool { return true }, // see linkOperator
	"rxAny": func(v string) bool {
		return sqlEvidence(v) || markupEvidence(v) || shellEvidence(v) || certainWindows(v)
	},
}

var textTests = map[string]func(string) bool{
	"detectSQLiText": sqlInText, "detectSQLiSecret": sqlInSecret, "commandInSecret": commandInSecret, "scriptInSecret": scriptInSecret,
	"sqlInAddress": inAddress(sqlInPart, nil), "commandInAddress": inAddress(commandOrCoded, commandOrCoded), "sqlInAddressForSure": inAddress(sqlForSure, nil), "commandInAddressForSure": inAddress(commandForSure, commandForAll),
	"commandInCookie": commandInCookie, "commandTwice": commandInCookie, "codeInName": codeInNameEncoded, "codeInNameForSure": codeInName, "nameOfSession": nameOfSession,
	"sqlInSession": sqlInSession, "scriptInSession": scriptInSession,
	"detectXSSContent": scriptInText,
}

func init() {
	for name, evidence := range confirmedBy {
		plugins.RegisterOperator(name, func(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
			rx, err := compileRX(o)
			if known := wellKnown[name]; known != nil {
				return &knownOperator{confirmedOperator{rx, evidence}, known}, err
			}
			return &confirmedOperator{rx, evidence}, err
		})
	}
	plugins.RegisterOperator("rxOutsideLinks", func(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		rx, err := compileRX(o)
		return &linkOperator{rx}, err
	})
	plugins.RegisterOperator("addressFromFile", newAddressOperator)
	plugins.RegisterOperator("secretFile", newFileOperator)
	plugins.RegisterOperator("functionFromFile", wordOperator(nameOfField))
	plugins.RegisterOperator("shellWordFromFile", wordOperator(longerVariable))
	plugins.RegisterOperator("rxProgram", newProgramOperator)
	for name, test := range textTests {
		plugins.RegisterOperator(name, func(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
			return textOperator(test), nil
		})
	}
}

// addressOperator is @pmFromFile for a list of internal addresses.
type addressOperator []string

func newAddressOperator(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	list, err := crsList(o.Arguments)
	return addressOperator(list), err
}

// crsList returns the words of a data file of CRS in lower case.
func crsList(name string) ([]string, error) {
	content, err := fs.ReadFile(crs.FS, "@owasp_crs/"+name)
	if err != nil {
		return nil, err
	}
	return wordLines(string(content)), nil
}

func wordLines(content string) []string {
	var list []string
	for _, line := range strings.Split(strings.ToLower(content), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			list = append(list, line)
		}
	}
	return list
}

func (list addressOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if !inFirstPlace(value) {
		return false
	}
	value = strings.ToLower(value)
	for _, address := range list {
		if strings.Contains(value, address) {
			tx.CaptureField(0, address)
			return true
		}
	}
	return false
}

// confirmedOperator matches when the expression does and the value looks like an attack.
type confirmedOperator struct {
	rx       *rxOperator
	evidence func(string) bool
}

func (o *confirmedOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	// The complete expression comes last: it costs the most, and in rows of a table it matches
	// often where nothing looks like an attack.
	return o.rx.mayMatch(tx, value) && o.evidence(value) && o.rx.Evaluate(tx, value)
}

// linkOperator does not see the arguments of an ordinary address. ?inv=INV/2026/12/001 does not
// compare anything with itself, as 1=1 does (CRS 942130 and 942133).
type linkOperator struct{ rx *rxOperator }

func (o *linkOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	return o.rx.mayMatch(tx, value) && o.rx.Evaluate(tx, withoutLinks(value))
}

type textOperator func(string) bool

func (o textOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if !o(value) {
		return false
	}
	tx.CaptureField(0, value)
	return true
}

// ---- The rule files ----------------------------------------------------------------------

// tunedFiles is the file system of CRS with the changes above.
type tunedFiles struct {
	fs.FS
	changed map[string][]byte
}

var tunedCRS = sync.OnceValues(func() (*tunedFiles, error) { return tuneCRS(crs.FS) })

// checkCRS returns an error when CRS no longer looks as the changes here and in
// crs_rce_variants.go expect. Without them more than half of all honest requests would be
// refused, so the engine does not start.
func checkCRS() error {
	if _, err := tunedCRS(); err != nil {
		return fmt.Errorf("OWASP CRS %s cannot be adapted: %w", crsVersion(), err)
	}
	if _, err := crsVariants(); err != nil {
		return fmt.Errorf("OWASP CRS %s cannot be adapted: %w", crsVersion(), err)
	}
	return nil
}

func tuneCRS(from fs.FS) (*tunedFiles, error) {
	out := &tunedFiles{FS: from, changed: map[string][]byte{}}
	for _, name := range []string{"REQUEST-920-PROTOCOL-ENFORCEMENT", "REQUEST-921-PROTOCOL-ATTACK", "REQUEST-922-MULTIPART-ATTACK", "REQUEST-930-APPLICATION-ATTACK-LFI", "REQUEST-931-APPLICATION-ATTACK-RFI",
		"REQUEST-932-APPLICATION-ATTACK-RCE", "REQUEST-933-APPLICATION-ATTACK-PHP", "REQUEST-934-APPLICATION-ATTACK-GENERIC", "REQUEST-941-APPLICATION-ATTACK-XSS",
		"REQUEST-942-APPLICATION-ATTACK-SQLI", "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION", "REQUEST-944-APPLICATION-ATTACK-JAVA"} {
		path := "@owasp_crs/" + name + ".conf"
		content, err := fs.ReadFile(from, path)
		if err != nil {
			return nil, err
		}
		out.changed[path] = content
	}
	for operator, ids := range tunedRules {
		for _, id := range ids {
			if err := out.edit(id, func(rule string) string { return replaceOperator(rule, operator) }); err != nil {
				return nil, err
			}
		}
	}
	for _, t := range tunedTexts {
		if err := out.edit(t.id, func(rule string) string { return strings.ReplaceAll(rule, t.old, t.new) }); err != nil {
			return nil, err
		}
	}
	for name, words := range tunedLists {
		path := "@owasp_crs/" + name
		content, err := fs.ReadFile(from, path)
		if err != nil {
			return nil, err
		}
		out.changed[path] = append(bytes.TrimRight(content, "\n"), "\n"+words...)
	}
	return out, nil
}

func replaceOperator(rule, operator string) string {
	if first, rest, found := strings.Cut(rule, `"id:`); found { // not the operator of a chained rule
		return replaceOperator(first, operator) + `"id:` + rest
	}
	for _, old := range []string{`"@rx `, `"@detectSQLi"`, `"@detectXSS"`} {
		if strings.Contains(rule, old) {
			return strings.Replace(rule, old, `"`+operator+old[len(strings.TrimRight(old, `" `)):], 1)
		}
	}
	return rule
}

// edit changes the text of one rule with the rules chained to it.
func (t *tunedFiles) edit(id int, change func(string) string) error {
	for path, content := range t.changed {
		number := bytes.Index(content, fmt.Appendf(nil, `"id:%d,`, id))
		if number < 0 {
			continue
		}
		start, length := bytes.LastIndex(content[:number], []byte("\nSecRule ")), bytes.Index(content[number:], []byte("\n\n"))
		if start < 0 {
			break
		}
		if length < 0 {
			length = len(content) - number // the last rule of the file
		}
		end := number + length
		rule := string(content[start:end])
		changed := change(rule)
		if changed == rule {
			return fmt.Errorf("rule %d looks different than expected", id)
		}
		t.changed[path] = []byte(string(content[:start]) + changed + string(content[end:]))
		return nil
	}
	return fmt.Errorf("rule %d not found", id)
}

func (t *tunedFiles) Open(name string) (fs.File, error) {
	content, ok := t.changed[name]
	if !ok {
		return t.FS.Open(name)
	}
	return &memoryFile{Reader: bytes.NewReader(content), name: name, size: int64(len(content))}, nil
}

type memoryFile struct {
	*bytes.Reader
	name string
	size int64
}

func (f *memoryFile) Stat() (fs.FileInfo, error) { return f, nil }
func (f *memoryFile) Close() error               { return nil }
func (f *memoryFile) Name() string               { return f.name[strings.LastIndex(f.name, "/")+1:] }
func (f *memoryFile) Size() int64                { return f.size }
func (f *memoryFile) Mode() fs.FileMode          { return 0o444 }
func (f *memoryFile) ModTime() time.Time         { return time.Time{} }
func (f *memoryFile) IsDir() bool                { return false }
func (f *memoryFile) Sys() any                   { return nil }
