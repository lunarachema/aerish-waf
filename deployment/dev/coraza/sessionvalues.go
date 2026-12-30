package main

// SQL and scripts in secrets: cookies with a session, the header Authorization, and passwords.
//
// The word lists of the rules for SQL and HTML do not look at them, because a random text
// with all signs of the keyboard contains "' ||", "<a" or "--" sooner or later: libinjection
// takes every second one of 4000 signs for a script. But an application that looks up its
// session in a database can be attacked there like anywhere else. So these expressions want
// a whole piece of an injection, which no chance puts together: a word of SQL with what has
// to stand around it, or a tag with its handler. sessionvalues_test.go counts how often they
// are wrong.

import (
	"encoding/base64"
	"regexp"
	"strings"

	"github.com/corazawaf/libinjection-go"
)

const (
	sqlGap   = `(?:[\s\x0b]|/\*(?:[^*]|\*+[^*/])*\*+/)` // between two words
	sqlValue = `(?:'[^']*'?|"[^"]*"?|@{0,2}[\w.$]+`     // 'a'  1  id  now()  a::text
	sqlOther = `(?:` + sqlGap + `*\([^()]*\)|::\w+)?)`
	sqlTerm  = sqlValue + sqlOther
	sqlFront = `(?:(?:not|binary)\b|[!~(+-]|` + sqlGap + `)*` // in front of a value
	sqlAnd   = `(?:x?or|and|not|having|where|div|mod)`
	sqlCmp   = `(?:[<>!]?=|<=?>|>|<|@[>@?]|<@|->>?|#>>?|\?[|&]?|&&|\b(?:not` + sqlGap + `+)?(?:r?like|ilike|in|between|regexp|similar|is|sounds)\b)`
	sqlOr    = `(?:\b(?:x?or|and)\b|\|\||&&)`
	sqlSign  = `(?:\|\||&&|<>|[<>]=?|[-+*/^%&|=])`
	sqlEnd   = `(?:[;#)]|--|/\*|(?:limit|order|group|union|and|or)\b)`
)

var sessionSQL = newQuickExpr(`(?i)` + strings.Join([]string{
	// a condition: ' or 1=1  ") and ("a"="a  1 or id like 'a  'or(1)=(1)
	`(?:['"` + "`" + `]\)*|\)|(?:^[\w.-]*\d[\w.-]*|['":=,]\d+)` + sqlGap + `)(?:` + sqlGap + `|\d+` + sqlGap + `)*` + sqlAnd + sqlGap + sqlFront + sqlTerm + sqlGap + `*\)*` + sqlGap + `*` + sqlCmp + sqlGap + `*\(*` + sqlGap + `*['"\d@\w.({$-]`,
	`['"` + "`" + `)]` + sqlAnd + `(?:['"]\w*['"]|[(!~+@-]+['"]?\w+['"]?)\)*[=<>]+[('"@!~-]*['"\w]`,
	`['"` + "`" + `]\)*` + sqlGap + `*(?:\|\||&&)` + sqlFront + sqlTerm + sqlGap + `*` + sqlCmp + sqlGap + `*['"\d]`,
	// one without a comparison: ' or true;  ' or 1--  '||(select  '||sleep(1)
	`['"` + "`" + `]\)*` + sqlGap + `*` + sqlAnd + sqlGap + sqlFront + `(?:true|false|null|\d+|'[^']*'|"[^"]*"|\w+` + sqlGap + `*\([^()]*\))` + sqlGap + `*\)*` + sqlGap + `*` + sqlEnd,
	`['"` + "`" + `]\)*` + sqlGap + `*(?:x?or|and)` + sqlGap + sqlFront + `\w+` + sqlGap + `*(?:[;#]|--|/\*)`,
	`['"` + "`" + `]` + sqlGap + `*(?:\|\||&&)` + sqlFront + `(?:true|false|null|\d+|\w\w+\([^()]*\))` + sqlGap + `*(?:[;#]|--|/\*|\|\|)`,
	`['"` + "`" + `]` + sqlGap + `*(?:\|\||&&|[-+*/^%=<>])` + sqlGap + `*\(+` + sqlGap + `*select\b`,
	// The shortest ones need no comment, because the quote of the query closes their last text:
	// ' or '1  '||'1'||'  ' or id or '  'or(1)or'  '-0-'  '*'  '='' or '
	`'\)*` + sqlGap + `*` + sqlOr + sqlFront + `(?:'[\w%.@-]*|true|false|null)$`,
	`"\)*` + sqlGap + `*(?:` + sqlOr + sqlGap + `|\|\||&&)` + sqlFront + `(?:"[\w%.@-]*|true|false|null)$`,
	`'\)*` + sqlGap + `*` + sqlOr + sqlFront + `(?:'[\w%.@-]*'|[\w.]+` + sqlOther + sqlGap + `*\)*` + sqlGap + `*` + sqlOr + sqlGap + `*\(*'`,
	`"\)*` + sqlGap + `*(?:` + sqlOr + sqlGap + `|\|\||&&)` + sqlFront + `(?:"[\w%.@-]*"|[\w.]+` + sqlOther + sqlGap + `*\)*` + sqlGap + `*(?:` + sqlOr + sqlGap + `|\|\||&&)` + sqlGap + `*\(*"`,
	`['"` + "`" + `]\)*` + sqlGap + `*(?:x?or|and)\(+` + sqlTerm + sqlGap + `*\)*` + sqlGap + `*(?:not` + sqlGap + `+)?(?:like|r?like|regexp|in|between|is)\b`,
	`^[\w.@-]*['"](?:` + sqlGap + `*` + sqlSign + sqlGap + `*-?\d+)*` + sqlGap + `*` + sqlSign + sqlGap + `*['"][\w.@-]*$`, `^[\w.@-]*(?:''|"")` + sqlGap + `*` + sqlSign + sqlGap + `*['"]$`,
	`^['"]=['"]['"]` + sqlGap + `*` + sqlOr,
	// where the query has no quotes: 1 or 1--  a or 1=1
	`^[\w.-]+\)*` + sqlGap + `+` + sqlOr + sqlGap + `+` + sqlFront + `(?:\d+|true|false|null)` + sqlGap + `*(?:=` + sqlGap + `*\d+|--|#|/\*)`,
	// a second query or statement
	`\bunion(?:` + sqlGap + `|\()+(?:all|distinct|select|table|values)\b`, `\b(?:except|intersect)` + sqlGap + `+(?:all` + sqlGap + `+)?(?:select|values|table)\b`,
	`\((?:` + sqlGap + `|\()*select\b`, `[;')]` + sqlGap + `*select` + sqlGap + `+[^;{}]+\bfrom\b`,
	`[;')\d]` + sqlGap + `*(?:(?:drop|alter|truncate|create(?:` + sqlGap + `+or` + sqlGap + `+replace)?)` + sqlGap +
		`+(?:table|database|view|user|index|function|procedure|schema|role|trigger)|update` + sqlGap + `+[\w.]+` + sqlGap + `+set|declare` + sqlGap + `+@)\b`,
	`[;')\d]` + sqlGap + `*(?:insert` + sqlGap + `+into|delete` + sqlGap + `+from|exec(?:ute)?` + sqlGap + `+[\w.@('"]|exec\(|select` + sqlGap + `+(?:[\d'"@]|null\b|\w+\())`,
	`['")\d]` + sqlGap + `*;` + sqlGap + `*(?:(?:table|copy|handler|prepare)` + sqlGap + `+\w+` + sqlGap + `*(?:$|;|--|to\b|from\b|open\b)|values` + sqlGap + `*\(|do` + sqlGap + `+\$|call` + sqlGap + `+[\w.]+\(|vacuum\b|begin` + sqlGap + `*;|` +
		`set` + sqlGap + `+(?:role|session|global|local|password|search_path|@)|(?:replace|merge)` + sqlGap + `+into|load` + sqlGap + `+data|rename` + sqlGap + `+table)`,
	`['"]` + sqlGap + `*(?:[<>!]?=|<>|<|>|~|\|\||[-+]|\b(?:not` + sqlGap + `+)?(?:like|rlike|regexp|similar` + sqlGap + `+to)\b)` + sqlGap + `*(?:'[^\s'"=]{0,3}'|\d)` + sqlGap + `*(?:;|--|#)(?:\s|$)`, `'` + sqlGap + `*::` + sqlGap + `*(?:text|int|bool|json|varchar|char|numeric|date|uuid|bytea|regclass)`,
	`^[\w.-]*'` + sqlGap + `*(?:[<>!]?=|<>|<|>)` + sqlGap + `*'\w{0,10}$`,
	`['")]` + sqlGap + `*;` + sqlGap + `*(?:(?:--|#)[\s+-]*$|(?:exec|shutdown|commit|rollback)\b)`,
	`\bcase` + sqlGap + `+when\b[^;]*\bthen\b`, `\bwaitfor` + sqlGap + `+(?:delay|time)\b`, `\binto` + sqlGap + `+(?:out|dump)file\b`, `\bprocedure` + sqlGap + `+analyse\b`,
	`['"\d)]` + sqlGap + `*(?:order|group)` + sqlGap + `+by` + sqlGap + `+[\w(]`,
	// functions and tables that only an attacker asks for
	`\b(?:benchmark|extractvalue|updatexml|load_file|randomblob|xmltype|pg_sleep|unhex|group_concat|current_setting|json_(?:extract|keys)|substr(?:ing)?|ascii|dbms_\w\w+\.\w\w+|utl_\w\w+\.\w\w+)` + sqlGap + `*\([^)]`,
	`\bsleep` + sqlGap + `*\(` + sqlGap + `*[\d.(@s]`, `(?:^|[^.\w])(?:version|database|user|current_user)` + sqlGap + `*\(` + sqlGap + `*\)`, `\binformation_schema\b|\bpg_catalog\b|\bsqlite_master\b|\bsysobjects\b|\bxp_(?:cmdshell|dirtree|fileexist|subdirs|reg\w\w\w+|servicecontrol|availablemedia|enum\w\w\w+|loginconfig|ntsec\w\w\w+|terminate_process|makecab)\b|\bsp_(?:exec|oacreate|configure|password)|@@(?:version|datadir|hostname)\b`,
	// the rest of the query as a comment, behind an ordinary value or at the end
	`^[\w.@:%+/-]*['"]` + sqlGap + `*\)*` + sqlGap + `*(?:--|#|/\*)[\s+-]*$`, `['"][ \t)]*--[ +-]+$`,
	`^['"]` + sqlGap + `*[-+*/=^%&|<>]{1,2}` + sqlGap + `*(?:['"]?$|\d*` + sqlGap + `*(?:--|#))`,
}, "|"))

func sqlInSession(v string) bool { return wholeSQL(sessionText(v)) }

// wholeSQL: complete pieces of an injection, in a value that is decoded.
func wholeSQL(v string) bool {
	if strings.IndexByte(v, 0xa0) >= 0 {
		v = noBreak.Replace(v)
	}
	if strings.Contains(v, "/*!") {
		v = versionComment.ReplaceAllString(v, " ")
	}
	return sessionSQL.matches(v) || certainSQL.matches(v) || sessionQuery.matches(v) || mongoScript(v)
}

// versionComment: MySQL runs what stands in /*!50000 ... */.
var versionComment = regexp.MustCompile(`/\*!\d*|\*/`)

// noBreak: MySQL takes this character for a blank.
var noBreak = strings.NewReplacer("\u00a0", " ", "\xa0", " ")

// sessionText is what the application reads: a cookie is decoded, and the header Authorization
// can have a name and a password in it.
func sessionText(v string) string {
	if len(v) > 6 && strings.EqualFold(v[:6], "basic ") {
		if user, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:])); err == nil {
			return string(user)
		}
	}
	return decodePercent(v, true)
}

// sessionQuery is a query of MongoDB: {"$ne":null} in a cookie with JSON, [$ne], ||this.password
var sessionQuery = newQuickExpr(`(?i)["'\[{]\$(?:ne|eq|gte?|lte?|nin|where|regex|exists|not|x?or|and|nor|expr|elemMatch|function)["'\]:]|` +
	`['"]\s*(?:\|\||&&)[^'"]{1,80}(?:\|\||&&)\s*['"]?$|` +
	`(?:\|\||&&|[;'"])\s*\(*!*\s*(?:this|obj|db)(?:\.\w|\[['"])|['"]\s*(?:\|\||&&)\s*['"]?\w+['"]?\s*===?\s*['"\d]`)

// sqlInSecret is for passwords and tokens, where any mixture of signs is honest.
func sqlInSecret(v string) bool {
	if wholeSQL(v) || codeAfterQuote(v) == wholeAttack {
		return true
	}
	found, _ := libinjection.IsSQLi(v)
	return found && sqlEvidence(v) && completeSQL.matches(v)
}

var completeSQL = newQuickExpr(`(?i)--|[=#(]|/\*|\b(?:select|like|union)\b`)

// sessionScript is what a page needs to run a script: a tag that can have one, a handler, an
// address with a script, or a call behind the end of a text in a script.
var sessionScript = newQuickExpr(`(?i)` + strings.Join([]string{
	`<\s*/?\s*(?:script|iframe|object|embed|applet|frame|frameset|style|link|base|meta|svg|math|img|image|body|html|form|input|button|video|audio|source|details|marquee|isindex|textarea|select|table|template|noscript|xml|animate|set)(?:[\s/>]|$)`,
	`<\s*/?\s*[a-z][\w:-]*[\s/][^<]*(?:on[a-z]{3,}|href|src|style|action|formaction|srcdoc|data)\s*=`,
	`(?:^|["'` + "`" + `\s/])\s*on[a-z]{3,}\s*=\s*["'` + "`" + `]?[^"'` + "`" + `]*[(` + "`" + `]`,
	`(?:java|vb|live)\s*script\s*:`, `data:text/html`, `document\s*\.\s*(?:cookie|domain|write|location)`,
	`["'` + "`" + `;)+*/-]\s*(?:alert|prompt|confirm|eval|fetch|settimeout|setinterval|import|atob)\s*[(` + "`" + `]`, `string\.fromcharcode`,
	`['"` + "`" + `]\s*\)*\s*;[\s{]*(?:\w+\s*:[\s{]*)*(?:(?:window|self|top|parent|frames|globalthis|document|location)\s*[.\[]|(?:location|name)\s*=)`,
	`\{\{[^{}]*(?:constructor|__proto__|\$eval|\$on)`, `@import\b`, `<\w(?:\s\w){3}`,
}, "|"))

// scriptInSecret is the same for passwords and tokens. libinjection knows more tags, and
// sessionScript knows javascript: and calls.
func scriptInSecret(v string) bool {
	return sessionScript.matches(v) || scriptInText(v)
}

func scriptInSession(v string) bool { return sessionScript.matches(sessionText(v)) }
