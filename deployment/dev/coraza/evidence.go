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
	"^\\W*(?:\\w+=)?\\s*(?:x?or|and)\\s+\\w+\\s*(?:!?=+|<>|like\\s|is\\s+n)", "^\\s*\\d+\\s*(?:!=|<=?>|=)\\s*\\d+\\s*$", "\\d['\"]\\s+['\"]\\s*\\d", "['\"].*\\b(?:or|and)\\s+['\"]\\d", "\\b(?:or|and)\\s*/\\*", "['\"]\\s*\\d+\\s+(?:or|and)\\s+\\d",
	// PostgreSQL and SQL Server
	"::\\s*jsonb?\\b", "\\bjsonb?_(?:extract|value|query|contains|search|keys|length|depth|type|valid|array|object|each|agg|typeof|build|populate|set|insert|replace|remove|unquote|tree|table|overlaps|path)\\w*\\s*\\(", "['\"]\\s*(?:<@|@>|\\?[|&]?\\s*(?:['\"]|array\\[)|->>?|#>>?)", "\\bset\\s+@\\w+", "\\b[xs]p_\\w{4,}|\\bopen(?:rowset|datasource)\\b|'(?:msdasql|sqloledb)'",
	// functions and names that only an attacker asks for
	"\\b(?:benchmark|extractvalue|updatexml|load_file|char|chr|unhex|hex|ascii|substring|substr|mid|group_concat|concat(?:_ws)?|version|database|user|current_user|xmltype|row_count|randomblob)\\s*\\(\\s*(?:0x|select|\\d|\\)|\\(|@@|version|user|database|load_file|current)",
	"\\b(?:pg_)?sleep\\s*\\(|waitfor\\s+delay|into\\s+(?:out|dump)file|xp_cmdshell|information_schema|@@\\w+|dbms_\\w+\\.|utl_http|sysobjects|pg_catalog|convert\\(\\s*int",
	// the rest of the query as a comment, comments instead of spaces
	"['\"`]\\s*\\)*\\s*(?:--(?:[\\s+-]|$)|#|/\\*|;\\s*(?:--|$))", "\\d\\s*\\)*\\s*(?:--[\\s+-]*|#\\s*|/\\*)$", ";\\s*--", "\\w/\\*(?:[^*]|\\*+[^*/])*\\*+/\\w", "/\\*!\\d*\\s*\\w", "/\\*[^*\\s]*/\\*", "/\\*!\\d*\\*/", "\\*/\\s*;\\s*/\\*", "['\"`]\\s*[-+*/%^&|=<>]{1,3}\\s*/\\*", "[;)]\\s*merge\\s+into\\s+\\w",
	"['\"`][^'\"`]*--[\\s+-]*$", "['\"`]\\s*(?:x?or|and)\\s+\\w+\\s*\\([^)]*\\)\\s*(?:;|$)", "['\"`]\\s*not\\s+(?:regexp|r?like|ilike|between|in|similar)\\b",
	"\\bprocedure\\s+analyse\\b", "\\bselect\\b.+\\bfrom\\b.*(?:--|#|/\\*)\\s*$",
}, "|"))

func sqlEvidence(v string) bool {
	if !sqlShapes.matches(v) {
		return false
	}
	if strings.IndexByte(v, '<') >= 0 && inIndonesian.matches(v) {
		marked := v
		if v = inIndonesian.re.ReplaceAllString(v, `${1}"id"$2`); !sqlShapes.matches(v) {
			return attackBetweenTags(marked)
		}
	}
	// "Open the menu; select an item from the list." No table has such a name.
	return !fromTheList.matches(v) || sqlShapes.matches(fromTheList.re.ReplaceAllString(v, " of the "))
}

var fromTheList = newQuickExpr(`(?i)\sfrom\s+(?:the|this|that|these|those|my|your|our|their|his|her)\s`)

// inIndonesian: Word marks a text in Indonesian with <span lang="IN">, which is no list in SQL.
var inIndonesian = newQuickExpr(`(?i)(<[a-z][\w:]*(?:\s+[\w:-]+\s*=\s*(?:"[^"<>]*"|'[^'<>]*'|[\w.#%-]+))*\s+(?:xml:)?lang\s*=\s*)(?:"in"|'in'|in)([\s/>])`)

// attackBetweenTags: the marks of Word are no attack, but what stands in them can be one, for an
// application that puts it into a query or a command: <p lang="IN">x' or id notnull-- </p>
// In front of it is a tag, so without a quote it stays a text in the query.
func attackBetweenTags(v string) bool {
	text := listNumber.ReplaceAllString(html.UnescapeString(anyTag.ReplaceAllString(v, " ")), "")
	return strings.ContainsAny(text, "'\"`") && (sqlInText(text) || brokenOut.matches(text) || mongoScript(text)) || unixWord.matches(text) || certainCommand(text)
}

// brokenOut: x' or array[id] is not null--  x'=email--  Something that goes on with the condition
// behind the first quote, and the end of a query.
var brokenOut = newQuickExpr(`(?is)^[^'"]*['"][\s)]*(?:(?:(?:x?or|and|not|is|in|like|between|collate|div|mod|sounds|glob|r?like|regexp)\b|[-+*/%^&|<>=!~]).*(?:--|#|/\*)|(?:x?or|and)\s+[\w.]+[\s(\[].*;)\s*$`)

var listNumber = regexp.MustCompile(`^\s*(?:\w{1,4}[.)]|[^\w\s'"` + "`" + `])?[\s\x{a0}]+`)

var anyTag = regexp.MustCompile(`<(?:!--\[[^\]<>]*\]--|/?[a-zA-Z][^<>]*)>`)

// withoutLinks takes the arguments out of ordinary addresses: letters, digits and the signs that
// numbers of orders have. Nothing in them can be a condition of its own.
func withoutLinks(v string) string {
	var b strings.Builder
	from := 0
	for i := 0; ; {
		at := strings.IndexByte(v[i:], '?')
		if at < 0 {
			break
		}
		at += i
		end := plainArguments(v, at+1)
		if end > 0 && endsLikeLink(v[from:at]) {
			b.WriteString(v[from : at+1])
			from = end
		}
		i = max(at+1, end)
	}
	if from == 0 {
		return v
	}
	return b.String() + v[from:]
}

// plainArguments returns where they end, or 0 when there is anything else in them.
func plainArguments(v string, i int) int {
	inValue, empty := false, true
	for ; i < len(v); i++ {
		switch c := v[i]; {
		case isNameByte(c) || c == '.' || c == '%' || c == '-':
			empty = false
		case !inValue && (c == '[' || c == ']'), inValue && strings.IndexByte("+/:,~@", c) >= 0:
		case c == '=' && !inValue && !empty:
			inValue = true
		case c == '&' && inValue:
			if inValue, empty = false, true; strings.HasPrefix(v[i:], "&amp;") {
				i += len("amp;")
			}
		default:
			if inValue && strings.IndexByte(" \t\r\n\"'<>)#", c) >= 0 {
				return i
			}
			return 0
		}
	}
	if !inValue {
		return 0
	}
	return i
}

// endsLikeLink: https://example.com/pay  /pay  pay.php
func endsLikeLink(v string) bool {
	i := len(v)
	for i > 0 && (isNameByte(v[i-1]) || strings.IndexByte("./%~:-", v[i-1]) >= 0) {
		i--
	}
	return i < len(v) && (i == 0 || strings.IndexByte(" \t\r\n\"'(=>", v[i-1]) >= 0)
}

// certainSQL is what libinjection does not know and what is too short for the word lists of
// CRS: conditions without a comparison, the operators of PostgreSQL for JSON and lists, and
// queries without SELECT.
var certainSQL = newQuickExpr(`(?i)` + strings.Join([]string{
	// ' or true; ...  ' or not false limit 1  1 or true--
	`(?:['"` + "`" + `]\)*|^\d[\w.-]*\)*` + sqlGap + `)` + sqlGap + `*(?:x?or|and|\|\||&&)(?:` + sqlGap + `|[(!])` + sqlFront + `(?:true|false|null)` + sqlGap + `*\)*` + sqlGap + `*(?:[;#=<>]|--|/\*|::|` +
		`\b(?:limit|offset|fetch|for|order|group|union|except|intersect|into|procedure|and|or|xor|is|in)\b)`,
	// ' or x'41';  ' or .1;  ' or @a;  ' or current_date;
	`['"` + "`" + `]\)*` + sqlGap + `*(?:x?or|and|\|\||&&)` + sqlGap + sqlFront + `(?:[bexn]'[^']*'|\.\d+|\$\w*\$[^$]*\$\w*\$|@{1,2}[\w.]+|current_\w+|interval` + sqlGap + `*'[^']*'` + sqlGap + `*\w+)` + sqlGap + `*(?:[;#]|--|/\*)`,
	// ' and data @> '{"a":1}  ' and tags && array['a']  ' and data->>'role' = 'admin
	`(?:['"` + "`" + `)]|^(?:json\.)?\d+)` + sqlGap + `*\)*` + sqlGap + `*(?:and|or|where|not)` + sqlGap + `[(\s]*[\w.]+(?:` + sqlGap + `*::` + sqlGap + `*\w+)?` + sqlGap + `*\)*` + sqlGap + `*(?:@>|<@|->>?|#>>?|@[?@]|\?[|&]?|&&|-\|-|!?~\*?|\[)` + sqlGap + `*\(*(?:'|"?\$|array\b|to_ts\w+)`,
	`['"` + "`" + `]` + sqlGap + `*(?:isnull|notnull)\b`, `'` + sqlGap + `*(?:!?~\*|!~|(?:not` + sqlGap + `+)?ilike\b)` + sqlGap + `*['(]`,
	`['"]\)*` + sqlGap + `*(?:x?or|and)` + sqlGap + `+(?:array|row)?[\[(][^\])]*[\])]` + sqlGap + `*[<>=]+` + sqlGap + `*(?:array|row|\(|\[)`,
	`'` + sqlGap + `*is` + sqlGap + `+(?:not` + sqlGap + `+)?(?:null|true|false|unknown)` + sqlGap + `*(?:[;#]|--|/\*|\bis\b)`,
	`'` + sqlGap + `*(?:and|or)` + sqlGap + `+[\w.]+` + sqlGap + `+is` + sqlGap + `+(?:not` + sqlGap + `+)?null` + sqlGap + `*(?:[;#]|--|/\*)`,
	// ' or id;  The quote is the only one before: "Enter 'username' or email; ..." is a sentence.
	`^[^'"]*['"]\)*` + sqlGap + `*(?:x?or|\|\|)` + sqlGap + `*(?:\w+[._])?(?:id|uid|rowid|user|username|e?mail|password|name|login)` + sqlGap + `*(?:[;#]|--|/\*)`,
	`^[^'"]*['"]\)*` + sqlGap + `*(?:x?or|and)` + sqlGap + `+[\w.]+` + sqlGap + `*(?:[<>=]+|(?:not` + sqlGap + `+)?like` + sqlGap + `)` + sqlGap + `*(?:'[^']*'|"[^"]*")` + sqlGap + `*(?:[;#]|--|/\*)`,
	// ' order by 5--  finds out how many columns the query has
	`(?:['"` + "`" + `]|^(?:json\.)?-?\d+)\)*` + sqlGap + `*(?:order|group)` + sqlGap + `+by` + sqlGap + `+\d[\d,\s]*(?:[;#]|--|/\*)`,
	// a second query that reads a table or a list
	`\b(?:union|except|intersect)(?:` + sqlGap + `+(?:all|distinct))?` + sqlGap + `+(?:table` + sqlGap + `+[\w."` + "`" + `]+` + sqlGap + `*(?:$|[;#)]|--|/\*|limit|order|union)|values` + sqlGap + `*(?:\(|row` + sqlGap + `*\())`,
}, "|"))

// maySQL answers no for codes, dates and short names without reading them letter by letter:
// without a quote, certainSQL needs at least "1 or true;", with a space or a comment in it.
func maySQL(v string) bool {
	if len(v) < len("'~*(") {
		return false
	}
	if strings.IndexByte(v, '\'') >= 0 || strings.IndexByte(v, '"') >= 0 || strings.IndexByte(v, '`') >= 0 {
		return true
	}
	return len(v) >= len("1 or true;") && (strings.IndexByte(v, ' ') >= 0 || strings.ContainsAny(v, "\t\n\v\f\r*"))
}

// sqlInText: libinjection also recognises correct SQL that somebody only writes about, and
// program code. In a longer text it needs evidence.
func sqlInText(v string) bool {
	if maySQL(v) && certainSQL.matches(v) {
		return true
	}
	found, _ := libinjection.IsSQLi(v)
	return found && (!isProse(v) || sqlEvidence(v))
}

// $in is missing, because lists with filters use it. CRS 4.7 did not know it either, and our
// rule 10141 finds it in a value that is a whole query.
var noSQLOperator = newQuickExpr(`(?i)\$(?:ne|eq|gte?|lte?|nin|where|regex|exists|type|not|x?or|and|nor|expr|all|elemMatch|size|mod|jsonSchema|function|accumulator)\b`)

func noSQLEvidence(v string) bool { return noSQLOperator.matches(v) }

// mongoShapes: MongoDB runs JavaScript in $where, so a value that ends up there can add a
// condition: 1||this.product. Program code in a text also has "a || this.b", therefore only
// what stands behind the first word of a value counts.
var mongoShapes = newQuickExpr(`(?i)` + strings.Join([]string{
	jsFront + `(?:\|\|?|&&?|\?\??|[+*%^<>]|[=!]==?|[<>]=|\b(?:or|and)\b)` + jsGap + `(?:(?:typeof|void)\b|[!(~+-])*` + jsGap + `\(*` + jsGap + `(?:(?:this|obj|db|globalthis)` + jsGap + `(?:\??\.` + jsGap + `\w|\[)|\w*\\u\{?[0-9a-f]{2})`,
	`^[\w.-]*['"]?\)*,(?:this|obj)(?:\.\w|\[['"])`, jsFront + `\|\|` + jsGap + `!*true` + jsGap + `(?:$|//|;)`,
	jsFront + `[;}]` + jsGap + `(?:return` + jsGap + `(?:[(!'"]|\b(?:true|false|this|obj|[01])\b)|(?:var|let|const)` + jsGap + `\w+` + jsGap + `=.*[;}]|(?:while|for|do|if|try)` + jsGap + `[({])`,
	`^(?:json\.)?` + jsGap + `[!(]*this\.\w+(?:\.\w+)*` + jsGap + `(?:[<>=!]=|[<>]|\.?(?:match|test|indexof|charat|substr|startswith|includes)` + jsGap + `\()`,
	`^` + jsGap + `\(*function` + jsGap + `\([\w,\s]*\)` + jsGap + `\{` + jsGap + `return` + jsGap + `[(!]*(?:true|1|this\.|obj\.|sleep)`,
}, "|"))

const (
	jsGap   = `(?:\s|/\*(?:[^*]|\*+[^*/])*\*+/)*`
	jsFront = "^[^\\s=(){}/,;|&?<>]*" + `(?:\s*(?:/\*(?:[^*]|\*+[^*/])*\*+/)?)*['"` + "`" + `)\]]*` + jsGap
)

func mongoScript(v string) bool { return mongoShapes.matches(v) }

// ---- Commands ----------------------------------------------------------------------------

var shellShapes = newQuickExpr(`(?is)` + strings.Join([]string{
	// a second command with something a command needs: ; cat /etc/passwd  | id  && whoami
	"(?:[;|&\\n]|\\$\\()\\s*(?:/[\\w/.]*/)?[a-z][\\w.+-]{1,20}(?:\\s+-{1,2}\\w|\\s+[~$*]|\\s+[~.]{0,2}/\\w|\\s+\\w+://|\\s+\\w:\\\\|\\s+(?:\\d+\\.\\d+\\.\\d+\\.\\d|(?:127|10|172|192)\\.\\d+\\.\\d)|\\s*[<>]\\s*(?:<|&?\\d|[~$]|/(?:etc|dev|tmp|var|proc|home|usr|bin)\\b|[\\w-]+\\.\\w))",
	// and a third one behind it. A line of a text also has a word and &: "Nama & ID", "peeled & cut".
	// So one of the two has to be known, unless there is not a single blank in the value.
	"(?:[;|&]|\\$\\()\\s*(?:/[\\w/.]*/)?[a-z][\\w.+-]{1,20}\\s*[|;&]\\s*(?:[/~$&]|(?:" + knownCommands + ")\\b)", "(?:[;|&]|\\$\\()\\s*(?:/[\\w/.]*/)?(?-i:" + knownCommands + ")\\s*[|;&]\\s*[a-z/~$&]", "^\\S*(?:[;|&]|\\$\\()(?:/[\\w/.]*/)?[a-z][\\w.+-]{1,20}[|;&][a-z/~$&]\\S*$", "\\n\\s*(?:/[\\w/.]*/)?(?-i:[a-z])[\\w.+-]{1,20}\\s*(?:[|;]|&&)\\s*[a-z/~$&]",
	// Unix tells ID and id apart, and "Nama & ID" is the head of a column. Windows does not: & DIR.
	"[;|&\\n]\\s*(?:(?-i:id|ls|ps|w|pwd|env|set|reboot|shutdown)|whoami|uname|ifconfig|ipconfig|netstat|hostname|dir)\\s*[;|&#]",
	// words of a text too, but alone they show the environment, the files or who was here. "First;
	// last; email" stays a text.
	"[;|&]\\s*(?-i:export|find|lastlog)\\s*[;|&]",
	// the end of a condition or a loop
	";;\\s*esac\\b", ";\\s*(?:fi|done)\\s*(?:$|[;|&)])", "[;&]\\s*(?-i:date|last|mount|df|du|free|who|users|groups|finger|lastlog|dmesg|lsof)\\s*\\|",
	"(?:[;|&]\\s*(?-i:ps|w|env|set)|[;|]\\s*(?-i:LS|PS)|[;|&\\n]\\s*(?:(?-i:id|ls|pwd|reboot|shutdown)|whoami|uname|ifconfig|ipconfig|netstat|hostname|dir))\\s*$", "[;|&\\n]\\s*chmod\\s+[-+=\\w]", "[;|&]\\s*ip\\s+(?:a|addr\\w*|link|route|neigh)\\b",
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
	"\\w(?:''|\"\"|``)(?:\\w|\\s+[\\w/.-])", "\\w(?:\\$\\(\\)|[<>]\\(\\))", "(?:^|[;|&\\s])\\w{1,8}\\\\[a-z]\\w*\\s+[/~.-]", "(?:^|[;|&\\s])\\w{1,4}'\\w{1,4}'\\w*\\s+/", "/\\w*\\?+[\\w?]*/|/\\w+\\[[^\\]\\s]{1,8}\\]|/\\[[^\\]\\s]{1,8}\\][\\w[?*]|/\\w+\\*/",
	"://\\[[^\\]\\s]{1,8}\\]", // http://[::1]/ is the server itself, and CRS 932130 takes it for such a word
	// '/**/[0]=alert(1)//  '/[alert(1)]/' are scripts, and CRS 932130 takes them for such a word too
	"\\*/\\[[^\\]]*\\]\\s*(?:=[^=]|\\.\\w+\\()", "/\\[[^\\[\\]\\s]*\\([^\\]]*\\]",
	"\\w\\$[@*]\\w", "\\w\\^\\w+.*\\s/", "%[a-z]+:~\\d",
}, "|"))

// knownCommands do something without an option or a file. Words of a text (date, sort, more) are
// not among them.
const knownCommands = `id|ls|ps|cat|sh|bash|zsh|dash|ksh|csh|curl|wget|nc|ncat|netcat|env|printenv|pwd|whoami|uname|ping6?|sleep|echo|printf|rm|cd|cp|mv|chmod|chown|touch|tee|xargs|base64|python[\d.]*|perl|php[\d.]*|ruby|node|ifconfig|ipconfig|netstat|hostname|nslookup|dig|kill|killall|reboot|shutdown|halt|poweroff|ip|dir|df|du|lsof|dmesg|arp|sudo|su|passwd|crontab|ssh|scp|telnet|ftp|tftp|nmap|openssl|mysql|psql|gcc|busybox|powershell|cmd|tasklist|systeminfo|awk|sed|grep|uniq|xxd|vi|vim|nano|mkfifo|systemctl|uptime|exec|eval|adduser|useradd|usermod|apt|aptitude|dnf|yum|apk|pacman|ar|arch|basename|dirname|bundler|cc|clang|chroot|cmp|cron|csplit|dd|diff|fc|fg|fmt|gdb|git|hexdump|htpasswd|iptables|irb|journalctl|jq|ld|ln|logname|lua|mkdir|mount|umount|nl|nm|npm|npx|od|perl5[\d.]*|pip3?|pr|rmdir|rev|sqlite3|ss|ssh-keygen|strace|stdbuf|tar|tcpdump|timedatectl|ulimit|unlink|unset|unzip|uudecode|uuencode|vimdiff|wc|zip|gzip|gunzip|bzip2|docker|kubectl|socat|lsblk|lscpu|lspci|getent|getcap|setsid|mysqldump|mongo|redis-cli|who|w`

func shellEvidence(v string) bool {
	if strings.Contains(v, "&") {
		v = html.UnescapeString(v) // the ; of &nbsp; ends no command
	}
	return shellShapes.matches(v)
}

// refererEvidence: the rules for commands in the Referer also find scripts, and /**/ between the words
// of SQL, which libinjection does not see in an address: 1';grant/**/all on users to public--
func refererEvidence(v string) bool {
	return shellEvidence(v) || sqlEvidence(v) || strings.Contains(v, "/*") && (wordOfSQL.matches(v) || commentAtSign.matches(v)) || lineBehindQuote.matches(v) || stringEvidence(v) || endOfQuery.matches(v)
}

var endOfQuery = newQuickExpr(`;\s*#\s*$`)

// commentAtSign: 1 =/**/"a"
var commentAtSign = newQuickExpr(`(?s)[-+%^&|=<>!~]\s*/\*.*?\*/|/\*.*?\*/\s*[-+%^&|=<>!~]`)

// lineBehindQuote: out of a text of a script, a call or =, and the rest of the line as a comment, or an
// address of another site: ';alert(1)//  "in location='//a.example'
var lineBehindQuote = newQuickExpr("(?s)['\"`].*[(=`].*[^:](?://|/\\*)")

// headerEvidence: a function inside a condition is more than its name, "how does concat() work":
// 1 and substr(a,1,1)>0x20  null||strcmp(a,1)  &sha1(1)#
func headerEvidence(v string) bool { return sqlEvidence(v) || callInCondition.matches(v) }

var callInCondition = newQuickExpr(`(?i)(?:(?:\b|\d)(?:x?or|not|having|div|mod|where|r?like|glob|regexp|union|minus|by|table|values|exists)\b|[-+*/%^&|=<>!~])[\s(!~+-]*\w+\s*\([^()]*\)` +
	`|(?:\b|\d)(?:and|between)\b[\s(!~+-]*\w+\s*\((?:[^()]+\)|\)\s*\S)|\bminus\s+(?:all\s+)?(?:select|values)\b`)

var wordOfSQL = newQuickExpr(`(?i)\b(?:` + strings.ReplaceAll(strings.TrimSpace(sqlJoins+strings.TrimSpace(sqlBefore)+sqlStatements), " ", "|") + `)\b`)

// braceShapes: {cat,/etc/passwd} {,id} l{s,x}a. Sets and templates also have such brackets:
// {1,2,3}  {nama,kelas}  {jumlah,number}
var braceShapes = newQuickExpr(`(?is)` + strings.Join([]string{
	"\\{,+\\s*[^\\d\\s,}]", "[^\\d\\s{,],\\}", "\\{[a-z][\\w./-]*,(?:-|[~$/.]|[^{}\\s,]*/|\\d+\\.\\d+\\.\\d)",
	"\\{(?:cat|ls|curl|wget|ping|nc|ncat|bash|sh|touch|rm|cp|mv|chmod|echo|head|tail|more|less|python\\d?|perl|php|ruby|node),",
	"(?:^|[=;|&\\s])\\w{1,8}\\{[a-z]{0,8},[a-z]{0,8}\\}\\w{1,8}(?:$|[;|&\\s])",
}, "|"))

func braceEvidence(v string) bool { return braceShapes.matches(v) || shellEvidence(v) }

var windowsShapes = newQuickExpr(`(?is)` + strings.Join([]string{
	"[;|&\\n]\\s*[\\w.\"'^]+\\s+(?:/[a-z?]{1,2}\\b|-\\w|\\w:\\\\|\\\\\\\\|%\\w+%|[\\w-]+\\.(?:[a-z]\\w{0,3}|7z)\\b|\\d+\\.\\d+\\.\\d+\\.\\d)",
	"[;|&]\\s*(?:ver|set)\\b[^;|&\\n]{0,60}(?:\\s*$|[;|&])",
	"[;|&]\\s*(?:dir|whoami|ipconfig|hostname|systeminfo|tasklist|net\\s+(?:user|view|start|localgroup)|type\\s|ping\\s)[^;|&]{0,60}(?:$|[;|&])",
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
	v = wordCondition.ReplaceAllString(v, emptyComment) // it also ends a tag or comment before it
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
	return markupThat(v, func(v string) bool { return scriptShapes.matches(v) || libinjection.IsXSS(v) })
}

func scriptInText(v string) bool { return markupThat(v, libinjection.IsXSS) }

// markupThat asks about the markup without what is harmless. With the comments of Word in it, the
// answer has to be no in three ways: as a browser reads it, when somebody takes the comments out
// (<scr<!--[endif]-->ipt>), and for the text in them.
func markupThat(v string, acts func(string) bool) bool {
	clean := withoutHarmlessMarkup(v)
	if acts(clean) {
		return true
	}
	return strings.Contains(v, "]-->") && wordCondition.MatchString(v) &&
		(acts(strings.ReplaceAll(clean, emptyComment, "")) || attackBetweenTags(v))
}

// wordCondition is a complete comment, which Word writes around the number of a list. In
// <!--[if gte mso 9]><xml> it goes on, and that stays.
var wordCondition = regexp.MustCompile(`(?i)<!--\[(?:if !?\w+|endif)\]-->`)

const emptyComment = "<!---->"

var templateCode = newQuickExpr(`(?is)\{\{[^}]*(?:constructor|__|\$|\[|\(|\d\s*[-+*/]\s*\d)`)

// stringShapes: out of a string in a script, then location=, name= and the like. In HTML and JSON
// a tag or another string comes before such a word. name itself is what another site has chosen, so
// f(name) and x.src=name count too.
var stringShapes = newQuickExpr(`(?is)['"][\s)\]}]*(?:<<|>>>?|[^\w\s'"]>?|in(?:stanceof)?\b\s*[<>]?)(?:[^<>"']|<(?:[\d\s=([{]|\w+[.=[(])|[=\d]>)*?(?:\bvalueof\b|\b(?:location|name|onerror)\b(?:[^\w"'<>=]|\.\w+|\[["']?\w*["']?\]|/\*[^*]*\*/)*=|\\u00[4-7][0-9a-f]|[\w\])]\s*=\s*name\b|\w\(name\))`)

func stringEvidence(v string) bool { return stringShapes.matches(v) || foreignForm.matches(v) }

// foreignForm: out of an attribute, then a form that sends what is typed into it to another site.
var foreignForm = newQuickExpr(`(?i)^[^<>]*['"][\s/]*>?\s*<\s*form\b[^<>]*\baction\s*=\s*['"]?\s*(?:https?:)?//`)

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
func encodedTwice(v string) bool { return dangerousTwice.matches(v) && !harmlessForm(v) }

// formInField: post_data=name=O%27Brien&city=Cork&zip=1 (the checkout of WooCommerce).
var formInField = newQuickExpr(`^` + strings.Repeat(formPair, 3) + `(?:` + formPair + `)*$`)

// longestFormInField: that of a shop has 3 KB.
const longestFormInField = 32 << 10

const formPair = `[\w.%\[\]-]+=[\w.%+*!'()~,:@/;$-]*(?:&|$)`

// harmlessForm: the application takes such a form apart itself, so its values are looked at here.
func harmlessForm(v string) bool {
	if len(v) > longestFormInField || !formInField.matches(v) {
		return false
	}
	for pair := range strings.SplitSeq(v, "&") {
		pair = decodePercent(pair, true)
		_, value, _ := strings.Cut(pair, "=")
		if dangerousTwice.matches(pair) || strings.ContainsAny(pair, "\x00\r\n") || strings.Contains(pair, "../") || sqlEvidence(value) || shellEvidence(value) || windowsEvidence(value) || markupEvidence(value) || templateCode.matches(value) {
			return false
		}
	}
	return true
}
