package main

// SQL, commands and program code in an address: in the path of the request, in the Referer
// and in the name of the program (User-Agent).
//
// The rules of CRS read an address as one text. libinjection needs to know where a value
// begins, so it does not see anything in /produk/1 or 1=1/foto, and in the Referer nearly all
// expressions for commands would take a semicolon in an ordinary address for the end of one.
// Here each part of an address is decoded and looked at by itself, like a field of a form.

import (
	"regexp"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

var sqlComment = regexp.MustCompile(`/\*(?:[^*]|\*+[^*/])*\*+/`)

// inAddress asks a question about each part of a path or address, and about the whole path if
// whole is not nil: "x & cmd /c dir" has a slash, also written as %2F.
func inAddress(test, whole func(string) bool) func(string) bool {
	return func(v string) bool {
		if _, rest, found := strings.Cut(v, "://"); found {
			// No browser sends a space here. What has one is no address, so all of it is a value.
			if strings.ContainsAny(v, " \t\n`<>\"") && test(v) {
				return true
			}
			at := strings.IndexAny(rest, "/?#")
			if at < 0 {
				return false
			}
			v = rest[at:]
		} else if !strings.HasPrefix(v, "/") {
			return !isWord(v) && test(decodePercent(v, false))
		}
		path, query, _ := strings.Cut(v, "?")
		if isWord(path) && query == "" {
			return false
		}
		path = decodePercent(path, false)
		if strings.Contains(path, "/*") {
			path = sqlComment.ReplaceAllString(path, " ") // the / of a comment ends no part
		}
		for part := range strings.SplitSeq(path, "/") {
			if !isWord(part) && test(part) {
				return true
			}
		}
		if whole != nil && !isWord(path) && whole(path) {
			return true
		}
		for pair := range strings.SplitSeq(query, "&") {
			name, value, _ := strings.Cut(pair, "=")
			if !isWord(value) && test(decodePercent(value, true)) || !isWord(name) && test(decodePercent(name, true)) {
				return true
			}
		}
		return false
	}
}

// isWord: nothing but letters, digits and what stands in ordinary paths.
func isWord(s string) bool {
	for i := range len(s) {
		if c := s[i]; !isLetter(c) && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' && c != '/' {
			return false
		}
	}
	return true
}

// sqlInPart: a search for "He said 'no' and left; ..." is allowed in a parameter, and then the
// address stands in the Referer of every picture of the result. So a sentence needs more than one
// piece of SQL here.
func sqlInPart(v string) bool {
	return (wholeSQL(v) && (!isProse(v) || sqlEvidence(v)) || sqlInText(v) && sqlEvidence(v)) && (!onlyWords(v) || sqlInText(v))
}

// onlyWords: "what is union select" is a search. There is no quote, comparison or list, which
// nearly every injection needs, and for the others there is libinjection. "sleep()", "(mysql)"
// and "- Stack Overflow" also occur in a search.
func onlyWords(v string) bool {
	return !strings.Contains(v, "--") && searchWords.matches(v) && !secondStatement.matches(v)
}

// secondStatement: SQL Server needs no semicolon between two statements, so after a number or the
// name of a column "drop table users" is a complete attack.
var secondStatement = newQuickExpr(`(?i)\bexec(?:ute)?\s+(?:\w*\.)*[xs]p_\w` +
	`|^\s*-?[\d.]+\s+(?:` + statementWords + `)\b|^\s*[\w.-]+\s+(?:` + statementWords + `)\s+\w+(?:\s+[\w.]+)?\s*$`)

const statementWords = `exec(?:ute)?|drop|delete|truncate|alter|create|insert|update|merge|procedure|shutdown|declare|waitfor|grant|backup|restore|kill|use|if|begin`

var searchWords = newQuickExpr(`^(?:[\w\s.?!:-]|[^\x00-\x7f]|\(\)|\s\(\w+\))+$`)

// commandInPart: the rule for commands of Unix (932236) looks at paths and fields only.
func commandInPart(v string) bool {
	if certainCommand(v) {
		return true
	}
	if !shellEvidence(v) {
		return false
	}
	rx := unixCommand()
	return rx != nil && rx.couldMatch(&quickText{text: v})
}

// commandOrCoded is for the policies above basic. There the name of a command may only come about in
// the shell: ; {wget,example.com/x}  & $'\x69\x64'  ; `echo id`  ;n$9c x
func commandOrCoded(v string) bool { return commandInPart(v) || codedCommand.matches(v) }

var codedCommand = newQuickExpr("[;|&\n]\\s*(?:\\{,*(?:" + knownCommands + "),[^\\s,]|\\$'\\\\[xu0-7]|(?:`|\\$\\()\\s*(?:echo|printf)\\s|[a-z]+\\$[\\d@*!][a-z]+\\s)")

func certainCommand(v string) bool {
	return certainWindows(v) || certainShell(v) || unixLine.matches(v)
}

// commandForAll is without startedCommand: at basic a page about "; nice cat" opens, and then its
// address may not take away its pictures.
func commandForAll(v string) bool {
	return certainWindows(v) || shellCommand.matches(v) || unixLine.matches(v)
}

// sqlForSure and commandForSure are for the policy basic, where a parameter is only refused when
// two rules find something: "between 'go' and 'install' or 'run'" and `git clone` pass there.
func sqlForSure(v string) bool {
	if isProse(v) {
		return wholeSQL(v) && sqlInText(v) && sqlEvidence(v)
	}
	return sqlInPart(v) && !asksAbout(v)
}

// asksAbout: "apa itu sleep(5)?" The page of such a search opens at basic. Nothing in it joins the
// function to a query.
func asksAbout(v string) bool {
	calls := 0
	for i, word := range strings.Fields(v) {
		name, inside, call := strings.Cut(strings.TrimRight(word, "?!."), "(")
		if call {
			calls++
		}
		if call && (i == 0 || strings.Trim(inside, "0123456789") != ")") || strings.IndexFunc(name, notLetter) >= 0 ||
			strings.Contains(sqlJoins+sqlBefore, " "+strings.ToLower(name)+" ") {
			return false
		}
	}
	return calls == 1
}

func notLetter(r rune) bool { return r != '_' && (r > 0x7f || !isLetter(byte(r))) }

func commandForSure(v string) bool {
	if strings.IndexByte(v, '`') >= 0 {
		return commandForAll(v) || strings.IndexByte(v, ' ') < 0 && unixWord.matches(v)
	}
	return commandForAll(v) || !isProse(v) && !listOfWords.matches(v) && commandInPart(v)
}

// listOfWords: "linux: ls; cat; pwd" is a search as well, and at basic its page opens.
var listOfWords = newQuickExpr(`^(?:[A-Za-z][A-Za-z ]*: )?[A-Za-z]\w+(?:; [A-Za-z]\w+){2,}[.?!]?$`)

// commandInCookie: the rules for commands look at a cookie as it was sent, so ;id written as
// %3Bid passes. PHP, Ruby and most frameworks for JavaScript decode it. Only what is certain
// counts, because a session of random signs has something like |w; sooner or later.
// commandTwice asks the same about a field that arrived as %253Bid: the engine has decoded it
// once, and an application that does so again would run the command.
func commandInCookie(v string) bool {
	if strings.IndexByte(v, '%') < 0 {
		return false
	}
	v = decodePercent(v, true)
	return unixWord.matches(v) || certainCommand(v)
}

// codeInName is for the name of the program and the Referer.
func codeInName(v string) bool {
	return programCode.matches(v) || commandForAll(v)
}

// codeInNameEncoded also reads PHP in a Referer as an application stores it: %3C?php. That is for
// the policies that refuse <?php in the search as well; at basic the page opens, and then its
// pictures have to.
func codeInNameEncoded(v string) bool {
	return codeInName(v) || strings.IndexByte(v, '%') >= 0 && phpCode.matches(decodePercent(v, true))
}

var phpCode = newQuickExpr(`(?i)<\?(?:php\b|=|\s)|\$\{\s*@`)

// programOperator is @rx for the name of a program. Some names are the word of a command, and
// old browsers have the language in brackets: node, (Linux; U; Android 4.4; id; ...)
type programOperator struct{ rx *rxOperator }

func newProgramOperator(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	rx, err := compileRX(o)
	return &programOperator{rx}, err
}

func (o *programOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if !o.rx.Evaluate(tx, value) || runtimeName.MatchString(value) || pipName.MatchString(value) {
		return false
	}
	value = browserLanguage.ReplaceAllString(value, "$1")
	value = runtimeVersion.ReplaceAllString(value, "$1")
	return o.rx.Evaluate(tx, value)
}

var (
	runtimeName     = regexp.MustCompile(`^(?i:node|go|java|php|perl|ruby|python\d?|lua|dotnet|curl|wget|bun|deno|git|docker)$`)
	pipName         = regexp.MustCompile(`^pip/[\w.]+ \{[\w\s":{},.\[\]()/+~-]*\}$`) // describes the system in JSON
	browserLanguage = regexp.MustCompile(`(\bU;\s*(?:(?:Android|Adr)\s[\w.]+;\s*)?)id(?:-id)?\s*(?:;|\)|$)`)
	runtimeVersion  = regexp.MustCompile(`([(;]\s*)(?i:go|java|php|perl|ruby|python|node|curl|lua)[ /]v?\d+(?:\.\d+){1,2}[\w.-]*(?:;|\)|$)`)
)

// unixCommand is the expression of our variant of CRS 932236.
var unixCommand = sync.OnceValue(func() *rxOperator {
	rules, _ := crsRCEVariants()
	for _, rule := range rules {
		if m := unixRule.FindStringSubmatch(rule); m != nil {
			rx, err := compileRX(plugintypes.OperatorOptions{Arguments: strings.ReplaceAll(m[1], `\"`, `"`)})
			if err == nil {
				return rx
			}
		}
	}
	return nil // checkCRS says what is wrong
})

var unixRule = regexp.MustCompile(`"@rxShell ((?:[^"\\]|\\.)*)" "id:` + crs932236VariantID + `,`)
