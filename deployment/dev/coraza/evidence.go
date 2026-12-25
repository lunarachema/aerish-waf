package main

// "Does this value look like an attack of this kind?" The second question of the tuned
// rules (crs_tuned.go). Each function looks for what an injection needs in order to work,
// for example a way out of the quotes, and not for words that also occur in letters.

import (
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/corazawaf/libinjection-go"
)

// quickExpr is an expression that runs in a table (rxdfa.go).
type quickExpr struct {
	re    *regexp.Regexp
	table *rxDFA
}

func newQuickExpr(expr string) *quickExpr {
	return &quickExpr{regexp.MustCompile(expr), newRxDFA(expr, false)}
}

func (q *quickExpr) matches(s string) bool {
	if q.table != nil {
		if matched, ok := q.table.match(s); ok {
			return matched
		}
	}
	return q.re.MatchString(s)
}

// isProse: a sentence of several words, unlike the short values attacks usually sit in.
func isProse(s string) bool {
	return len(strings.Fields(s)) >= 6
}

// ---- SQL ---------------------------------------------------------------------------------

var sqlShapes = newQuickExpr(`(?is)` + strings.Join([]string{
	// out of a string or bracket, then a condition: ' or 1  ") and (
	"['\"`)]\\s*(?:x?or|and|not|like|r?like|between|having|union|regexp|div|in|is|\\|\\||&&)\\b[\\s(]*['\"`(\\d@!~+-]",
	"['\"`]\\s*(?:<=?>?|>=?|!?=)\\s*['\"`(\\d@~]\\s*(?:select|\\w+\\(|['\"`]?\\w*['\"`]?\\s*(?:=|--|#|$))",
	"['\"`]\\s*[-+*/%^&|]\\s*(?:@|\\w+\\(|\\d+\\s*(?:--|#|=|[-+*/%^&|]\\s*['\"`])|['\"`]\\w*['\"`]?\\s*(?:=|--|#|$))",
	"['\"`]\\s*(?:\\|\\||&&)",
	// a condition that compares two constants: or 1=1  and 'a'='a'
	"\\b(?:x?or|and|having|where|when|not)\\s*\\(*\\s*(?:\\d+|'[^']*'|\"[^\"]*\"|true|false|null)\\s*\\)*\\s*(?:=|<|>|!=|\\blike\\b|\\bin\\b|\\bbetween\\b|\\bis\\b)",
	// a second statement, a second query
	"\\bunion(?:\\s|/\\*.*?\\*/|\\()+(?:all|distinct|select)\\b[^a-z]*(?:select|null|\\d|['\"`(@]|\\w+\\s*,|\\w+\\s+from)",
	"(?:^|['\"`;)]|\\d)\\s*;?\\s*(?:drop|alter|truncate|create)\\s+(?:table|database|view|user|index|function|procedure)\\b",
	"['\"`;)]\\s*(?:insert\\s+into|delete\\s+from|update\\s+\\w+\\s+set|exec(?:ute)?\\s|declare\\s|shutdown\\b|select\\s.*\\bfrom\\b)",
	"\\(\\s*select\\b", "\\bcase\\s+when\\b.*\\bthen\\b.*\\bend\\b",
	"\\bunion(?:\\s|\\+|/\\*.*?\\*/|\\()+(?:(?:all|distinct)[\\s+(]+)?select\\b", "\\b(?:except|intersect)\\s+(?:all\\s+)?(?:select|values)\\b",
	"\\)\\s*when\\b.*\\bthen\\b", "\\bhaving\\s+\\w+\\s*\\([^)]*\\)\\s*[<>=]", "\\bselect\\s+(?:0x|@@|null\\b|\\d|(?:i?if|char|ascii|substr\\w*|cast|convert|sleep|version|user)\\s*\\()",
	"^\\W*(?:\\w+=)?\\s*(?:x?or|and)\\s+\\w+\\s*(?:!?=+|<>|like\\s|is\\s+n)", "^\\s*\\d+\\s*(?:!=|<=?>|=)\\s*\\d+\\s*$", "\\d['\"]\\s+['\"]\\s*\\d", "['\"].{0,60}\\b(?:or|and)\\s+['\"]\\d", "\\b(?:or|and)\\s*/\\*", "['\"]\\s*\\d+\\s+(?:or|and)\\s+\\d",
	// PostgreSQL and SQL Server
	"::\\s*jsonb?\\b", "['\"]\\s*(?:<@|@>|\\?[|&]?\\s*(?:['\"]|array\\[)|->>?|#>>?)", "\\bset\\s+@\\w+", "\\b[xs]p_\\w{4,}|\\bopen(?:rowset|datasource)\\b|'(?:msdasql|sqloledb)'",
	// functions and names that only an attacker asks for
	"\\b(?:benchmark|extractvalue|updatexml|load_file|char|chr|unhex|hex|ascii|substring|substr|mid|group_concat|concat(?:_ws)?|version|database|user|current_user|xmltype|row_count|randomblob)\\s*\\(\\s*(?:0x|select|\\d|\\)|\\(|@@|version|user|database|load_file|current)",
	"\\b(?:pg_)?sleep\\s*\\(|waitfor\\s+delay|into\\s+(?:out|dump)file|xp_cmdshell|information_schema|@@\\w+|dbms_\\w+\\.|utl_http|sysobjects|pg_catalog|convert\\(\\s*int",
	// the rest of the query as a comment, comments instead of spaces
	"['\"`]\\s*\\)*\\s*(?:--(?:[\\s+-]|$)|#|/\\*|;\\s*(?:--|$))", "\\d\\s*\\)*\\s*(?:--[\\s+-]*|#\\s*|/\\*)$", ";\\s*--", "\\w/\\*.{0,60}?\\*/\\w", "/\\*!\\d*\\s*\\w",
	"['\"`][^'\"`]{0,120}--[\\s+-]*$", "['\"`]\\s*(?:x?or|and)\\s+\\w+\\s*\\([^)]*\\)\\s*(?:;|$)", "['\"`]\\s*not\\s+(?:regexp|r?like|ilike|between|in|similar)\\b",
	"\\bprocedure\\s+analyse\\b", "\\bselect\\b.{1,200}\\bfrom\\b.{0,100}(?:--|#|/\\*)\\s*$",
}, "|"))

func sqlEvidence(v string) bool { return sqlShapes.matches(v) }

// sqlInText: libinjection also recognises correct SQL that somebody only writes about, and
// program code. In a longer text it needs evidence.
func sqlInText(v string) bool {
	found, _ := libinjection.IsSQLi(v)
	return found && (!isProse(v) || sqlEvidence(v))
}

// sqlInSecret is for passwords and tokens, where any mixture of signs is honest.
func sqlInSecret(v string) bool {
	found, _ := libinjection.IsSQLi(v)
	return found && sqlEvidence(v) && completeSQL.matches(v)
}

var completeSQL = newQuickExpr(`(?i)--|[=#(]|/\*|\b(?:select|like|union)\b`)

// $in is missing, because lists with filters use it. CRS 4.7 did not know it either, and our
// rule 10141 finds it in a value that is a whole query.
var noSQLOperator = newQuickExpr(`(?i)\$(?:ne|eq|gte?|lte?|nin|where|regex|exists|type|not|x?or|and|nor|expr|all|elemMatch|size|mod|jsonSchema|function|accumulator)\b`)

func noSQLEvidence(v string) bool { return noSQLOperator.matches(v) }

// ---- Commands ----------------------------------------------------------------------------

var shellShapes = newQuickExpr(`(?is)` + strings.Join([]string{
	// a second command with something a command needs: ; cat /etc/passwd  | id  && whoami
	"(?:[;|&\\n]|\\$\\()\\s*(?:/[\\w/.]*/)?[a-z][\\w.+-]{1,20}(?:\\s+-{1,2}\\w|\\s+[~$*]|\\s+[~.]{0,2}/\\w|\\s+\\w+://|\\s+\\w:\\\\|\\s+\\d+\\.\\d+\\.\\d+|\\s*[|;&]\\s*[a-z/~$&]|\\s*[<>]\\s*(?:<|&?\\d|[~$]|/(?:etc|dev|tmp|var|proc|home|usr|bin)\\b|[\\w-]+\\.\\w))",
	"[;|&\\n]\\s*(?:id|ls|ps|w|whoami|uname|pwd|env|set|ifconfig|ipconfig|netstat|hostname|dir|reboot|shutdown)\\s*[;|&#]",
	"(?:[;|&]\\s*(?:ps|w|env|set)|[;|&\\n]\\s*(?:id|ls|whoami|uname|pwd|ifconfig|ipconfig|netstat|hostname|dir|reboot|shutdown))\\s*$", "[;|&\\n]\\s*chmod\\s+[-+=\\w]", "[;|&]\\s*ip\\s+(?:a|addr\\w*|link|route|neigh)\\b",
	"(?:^|[^\\s`(])`[^`]+`(?:$|[^\\s.,)`:;])", "^`[^`]+`$",
	// parts of the shell itself
	"\\$\\{(?:ifs|path|home|shell|pwd|user|[@#!*])", "\\$\\{[^}]*[^\\w}.\\s][^}]*\\}", "\\$ifs\\b", "\\$\\((?:\\w+[\\s)]|[/<(])", "[<>]\\([\\w/]",
	"/dev/(?:tcp|udp|null)", "/(?:bin|sbin|etc|proc|tmp)/\\S", "\\b(?:ba|z|k|c|da)?sh\\s+-[ci]\\b", "\\bcmd(?:\\.exe)?\\s*/[ck]\\b", "powershell",
	"\\(\\)\\s*\\{", "\\b(?:python|perl|ruby|php|node)[\\d.]*\\s+-[cer]\\b",
	"<<<", "[;|]\\s*(?:top|who|sh|bash|php[\\d.]*|python[\\d.]*|perl|ruby|visudo|passwd)\\b", "[;|&]\\s*cd\\s", "\\bcd\\s+[/~.][\\w/.~-]*\\s*[;&|]",
	"^\\s*(?:time|strace|env|sudo|exec|busybox|nohup|timeout|nice|command|xargs)\\s+[a-z./-]", "\\b(?:time|nohup)\\s*;\\s*[a-z]", "^\\s*[a-z][\\w.]*\\s+-{1,2}[a-z]",
	"\\$\\[[^\\]]*[-+*/][^\\]]*\\]", "[;|&]\\s*\\(\\w+\\)", "\\{[^{}\\s]+,-\\w", "\\$\\{['\"`]", "\\balias\\s+[^\\s=]+=", "\\$\\w+(?:/\\*.*?\\*/)?\\[[^\\]]*\\](?:/\\*.*?\\*/|\\[[^\\]]*\\]|\\s)*\\(",
	// a command put together from variables: a=/etc&&c=cat&&$c $a
	"\\w=[^;&]*(?:;|&&).*\\$\\w", "\\w\\$[!?@*$_-]\\w.*(?:/|\\s-|;)", "\\\\!\\w",
	// words cut into pieces so that nobody recognises them: c''at  c\at  /e??/passwd
	"\\w(?:''|\"\"|``)(?:\\w|\\s+[\\w/.-])", "\\w(?:\\$\\(\\)|[<>]\\(\\))", "(?:^|[;|&\\s])\\w{1,8}\\\\[a-z]\\w*\\s+[/~.-]", "(?:^|[;|&\\s])\\w{1,4}'\\w{1,4}'\\w*\\s+/", "/\\w*\\?+[\\w?]*/|/\\w*\\[[^\\]\\s]{1,8}\\]\\w*|/\\w+\\*/",
	"\\w\\$[@*]\\w", "\\w\\^\\w+.*\\s/", "%[a-z]+:~\\d",
}, "|"))

func shellEvidence(v string) bool {
	if strings.Contains(v, "&") {
		v = html.UnescapeString(v) // the ; of &nbsp; ends no command
	}
	return shellShapes.matches(v)
}

// braceShapes: {cat,/etc/passwd} {,id} l{s,x}a. Sets and templates also have such brackets:
// {1,2,3}  {nama,kelas}  {jumlah,number}
var braceShapes = newQuickExpr(`(?is)` + strings.Join([]string{
	"\\{,+\\s*[^\\d\\s,}]", "[^\\d\\s{,],\\}", "\\{[a-z][\\w./-]*,(?:-|[~$/.]|[^{}\\s,]*/|\\d+\\.\\d+\\.\\d)",
	"\\{(?:cat|ls|curl|wget|ping|nc|ncat|bash|sh|touch|rm|cp|mv|chmod|echo|head|tail|more|less|python\\d?|perl|php|ruby|node),",
	"(?:^|[=;|&\\s])\\w{1,8}\\{[a-z]{0,8},[a-z]{0,8}\\}\\w{1,8}(?:$|[;|&\\s])",
}, "|"))

func braceEvidence(v string) bool { return braceShapes.matches(v) || shellEvidence(v) }

var windowsShapes = newQuickExpr(`(?is)` + strings.Join([]string{
	"[;|&\\n]\\s*[\\w.\"'^]+\\s+(?:/[a-z?]{1,2}\\b|-\\w|\\w:\\\\|\\\\\\\\|%\\w+%|[\\w-]+\\.\\w{1,4}\\b)",
	"[;|&]\\s*(?:dir|whoami|ver|set|ipconfig|hostname|systeminfo|tasklist|net\\s+(?:user|view|start|localgroup)|type\\s|ping\\s)[^;|&]{0,60}(?:$|[;|&])",
	"[;|&]\\s*\\w+\\s+(?:https?|ftp|file)://", "[;|&]\\s*(?:iex|iwr|irm)\\b", "[;|&]\\s*\\w+(?:\\s*[<>]\\s*\\w|/[a-z]\\s)", "[;|&]\\s*\\w+\\s+/\\w",
	"[;|&\\n]\\s*at\\s+\\d{1,2}:\\d\\d\\s+(?:/\\w|cmd\\b|\\S+\\.(?:exe|bat|cmd)\\b)",
	"(?:^|[;|&])\\s*if\\b[^{;]*(?:==[^{]*$|\\b(?:equ|neq|lss|leq|gtr|geq)\\b|cmdextversion)",
	"powershell|\\bcmd(?:\\.exe)?\\s*/[ck]\\b", "\\bif\\s+(?:/i\\s+)?(?:not\\s+)?(?:exist|errorlevel|defined)\\b", "\\bfor\\s+(?:/[dflr]\\s+)*[^%]{0,60}%{1,2}\\w+\\s+in\\s*\\(", "%[a-z]+:~\\d", "\\w\\^\\w+\\^?\\w*\\s",
}, "|"))

func windowsEvidence(v string) bool { return windowsShapes.matches(v) }

// ---- Markup and scripts ------------------------------------------------------------------

var (
	scriptShapes = newQuickExpr(`(?is)` + strings.Join([]string{
		"\\bon[a-z]{3,40}\\s*=", "\\bformaction\\s*=", "<!--\\s*#", "<\\w(?:\\s\\w){3}", "<\\s*\\w+:\\w*(?:script|frame)", "(?:java|vb|live)\\s*script\\s*:", "data:text/html", "\\bsrcdoc\\s*=",
		"<\\s*/?\\s*(?:script|object|embed|applet|meta|base|link|style|frame|iframe|xml|isindex|import)\\b", "@import",
		"document\\s*\\.\\s*(?:cookie|domain|write|location)", "\\b(?:alert|prompt|confirm|eval)\\s*[(`]", "string\\.fromcharcode",
		"\\bexpression\\s*\\(", "-moz-binding", "\\{\\{.*(?:constructor|__proto__|\\$eval|\\$on|\\[|\\().*\\}\\}",
	}, "|"))
	harmlessStyle = regexp.MustCompile(`(?i)\s+style\s*=\s*("[^"<>]*"|'[^'<>]*')`)
	harmfulStyle  = regexp.MustCompile(`(?i)expression|javascript|vbscript|behaviou?r|binding|data:|\\|&#|/\*|@import`)
	trustedFrame  = regexp.MustCompile(`(?i)<iframe\s((?:[\w-]+(?:\s*=\s*(?:"[^"<>]*"|'[^'<>]*'))?\s*)*)>\s*</iframe>`)
	frameSource   = regexp.MustCompile(`(?i)^(?:https:)?//(?:www\.)?(?:google\.com/maps/|maps\.google\.com/|youtube(?:-nocookie)?\.com/embed/|player\.vimeo\.com/|docs\.google\.com/|drive\.google\.com/|open\.spotify\.com/embed)`)
	// A photo pasted into an editor. libinjection refuses every address that starts with data.
	pastedPhoto = regexp.MustCompile(`(?i)\ssrc\s*=\s*["'](?:data:image/(?:png|jpe?g|gif|webp|bmp);base64,[a-z0-9+/=\s]*|\[data\])["']`)
	frameParts  = regexp.MustCompile(`(?i)([\w-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'))?`)
)

// xmlDeclaration is the first line of an XML document. Browsers skip it like a comment.
// That is only certain while no tag or quoted value is open, so nothing before it may
// contain < or a quote. <?xml-stylesheet and <?xml:namespace can load code and stay.
var xmlDeclaration = regexp.MustCompile("^([^<\"'`]*)" +
	`<\?xml\s+version\s*=\s*["']1\.[01]["'](?:\s+encoding\s*=\s*["'][\w.:-]+["'])?(?:\s+standalone\s*=\s*["'](?:yes|no)["'])?\s*\?>`)

// lineDrawing is a complete SVG of nothing but shapes, as icons in a copied page are.
// libinjection refuses the word svg itself. No value or text may contain = or a quote:
// where a page prints the value inside an attribute, those would start an event handler.
var (
	lineDrawing = regexp.MustCompile("(?i)<svg" + drawingAttrs + `>(?:[^<="'` + "`" + `]|</?(?:` + drawingShapes + `)` + drawingAttrs + `/?>)*</svg\s*>`)
	// Handlers and addresses. A drawing that has one is left to libinjection.
	drawingActs = regexp.MustCompile(`(?i)\s(?:on|xmlns|style|[\w:-]*(?:href|src))[\w:-]*\s*=`)
)

const (
	drawingShapes = `g|path|circle|ellipse|rect|line|polyline|polygon|defs|title|desc|text|tspan|stop|(?:linear|radial)gradient|clippath`
	drawingAttrs  = `(?:\s+[a-z][\w:-]*\s*=\s*(?:"[^"'<>=` + "`" + `]*"|'[^"'<>=` + "`" + `]*'))*\s*`
)

// withoutHarmlessMarkup removes what every editor produces and libinjection dislikes:
// colours and alignment, pasted photos, line drawings, embedded maps and videos of
// well-known services, and the first line of an XML document.
func withoutHarmlessMarkup(v string) string {
	if !strings.Contains(v, "<") {
		return v
	}
	v = harmlessStyle.ReplaceAllStringFunc(v, func(style string) string {
		if harmfulStyle.MatchString(style) {
			return style
		}
		return ""
	})
	v = pastedPhoto.ReplaceAllString(v, "")
	v = xmlDeclaration.ReplaceAllString(v, "$1")
	if strings.Contains(v, "</svg") || strings.Contains(v, "</SVG") { // spares every other text the search
		v = lineDrawing.ReplaceAllStringFunc(v, func(drawing string) string {
			if drawingActs.MatchString(drawing) {
				return drawing
			}
			return ""
		})
	}
	return trustedFrame.ReplaceAllStringFunc(v, func(frame string) string {
		trusted := false
		for _, part := range frameParts.FindAllStringSubmatch(trustedFrame.FindStringSubmatch(frame)[1], -1) {
			name := strings.ToLower(part[1])
			if strings.HasPrefix(name, "on") || name == "srcdoc" {
				return frame
			}
			trusted = trusted || name == "src" && frameSource.MatchString(part[2]+part[3])
		}
		if trusted {
			return ""
		}
		return frame
	})
}

func markupEvidence(v string) bool {
	v = withoutHarmlessMarkup(v)
	return scriptShapes.matches(v) || libinjection.IsXSS(v)
}

var templateCode = newQuickExpr(`(?is)\{\{[^}]*(?:constructor|__|\$|\[|\(|\d\s*[-+*/]\s*\d)`)

func scriptEvidence(v string) bool { return templateCode.matches(v) }

// callShapes: import and fetch are also words of a menu ("Import (CSV)") and of a program that
// somebody shows. They count when they load an address.
var callShapes = newQuickExpr("(?i)\\b(?:(?:eval|set(?:timeout|interval)|new\\s+function|alert|atob|btoa|prompt|confirm)\\s*[({]|(?:import|fetch)\\s*\\(\\s*[\"'`/])")

func callEvidence(v string) bool { return callShapes.matches(v) }

// insideShapes: ${nama} is a placeholder in a message. An attack has more than a name in it.
var insideShapes = newQuickExpr(`(?s)\$\s*\{[^{}]*[^\w{}.\s][^{}]*\}`)

func insideEvidence(v string) bool { return insideShapes.matches(v) }

// ---- Addresses ---------------------------------------------------------------------------

var includeShapes = newQuickExpr(`(?i)(?:\?|%00|\.(?:php\d?|phtml|phar|inc|txt|asp|aspx|jsp|cgi|pl|py|sh|rb|class|dat|log)(?:[?#;].*)?)$`)

// includeEvidence: an address of another host is ordinary data (a video, the page to
// return to after signing in). It is an attack when it names a program to be loaded.
func includeEvidence(v string) bool {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, " \t\r\n<") {
		return false // a text with a link in it
	}
	u, err := url.Parse(v)
	if err != nil {
		return true
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "":
		return u.User != nil || includeShapes.matches(v)
	case "mailto", "tel", "sms", "whatsapp", "intent", "geo":
		return false
	}
	return true
}

// inFirstPlace: an internal address is dangerous when the application opens it, so when it
// is the value and not a word in a longer text.
func inFirstPlace(v string) bool { return !isProse(v) }

var dangerousTwice = newQuickExpr(`(?i)%(?:0[0-9a-f]|1[0-9a-f]|2[27458bce]|3[bce]|5[ce]|60|7[bcd])`)

// encodedTwice: %20 inside a value is a link that somebody pasted. Encoded quotes,
// brackets or control characters hide something.
func encodedTwice(v string) bool { return dangerousTwice.matches(v) }
