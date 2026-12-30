package main

// Does a password leave the text it stands in and go on as code? There an operator has to follow
// the quote, then a value, and so on up to a comment or up to a text that the quote of the
// application closes: '='%  '&(true)#  'rlike'.  '-(location='//a.example')-'. A random password
// breaks off after one or two signs, so this needs no list of attacks.

import (
	"regexp"
	"strings"
)

type codeBreak int

const (
	noBreakOut  codeBreak = iota
	maybeCode             // the rules for SQL and scripts have to look at it
	wholeAttack           // behind a quote, with operators of SQL only, and nothing behind the comment
)

// All rules look at what is longer than a password, or takes more steps to read.
const longestPassword, mostBreakSteps = 4096, 4096

// codeAfterQuote looks behind each quote, and at the start: with a \ as the name of the user the
// password stands outside of the quotes, and so does x in  or(true)#
func codeAfterQuote(v string) codeBreak {
	found, steps := noBreakOut, 0
	if len(v) > longestPassword { // filled up, so what counts is at one of the ends
		found, v = maybeCode, v[:longestPassword/2]+v[len(v)-longestPassword/2:]
	}
	for at := -1; at < len(v); at++ {
		if at >= 0 && v[at] != '\'' && v[at] != '"' && v[at] != '`' {
			continue
		}
		if found = max(found, goesOnAsCode(v, at, &steps)); found == wholeAttack {
			return found
		}
		if steps > mostBreakSteps {
			return max(found, maybeCode)
		}
	}
	return found
}

// goesOnAsCode reads values and operators in turn. at is the place of the quote, -1 the start.
func goesOnAsCode(v string, at int, steps *int) codeBreak {
	quote := byte(0)
	if at >= 0 {
		quote = v[at]
	}
	onlySQL, operators, value := quote != 0, 0, true // value: the last piece was one
	const aWord, aText, aNumber = 1, 2, 3
	last := aText
	sure := func(end string) codeBreak {
		if onlySQL && strings.Trim(end, "#-+;%.^") == "" {
			return wholeAttack
		}
		return maybeCode
	}
	i, depth, number := at+1, 0, false // number: 1or(1)  (1)or(1)  id;drop`x` where the query has no quotes
	if at < 0 && !strings.HasPrefix(v, "-") {
		i = len(leadingValue.FindString(v))
		number = i > 0
		if number && (strings.HasPrefix(v[i:], "--") || strings.HasPrefix(v[i:], "/*")) {
			return maybeCode
		}
	}
	for i < len(v) {
		if *steps++; *steps > mostBreakSteps {
			return maybeCode
		}
		c, rest := v[i], v[i:]
		if operators > 0 && value && (c == '#' || c == ';' || strings.HasPrefix(rest, "--") || strings.HasPrefix(rest, "//") || strings.HasPrefix(rest, "/*")) {
			return sure(rest)
		}
		if value && strings.HasPrefix(rest, "<!--") { // a comment of JavaScript, too
			return maybeCode
		}
		switch {
		case c == '\'' || c == '"' || c == '`':
			if value && (operators == 0 && c == quote || last != aText && c != '`') {
				return noBreakOut // the next quote is looked at by itself
			}
			end := strings.IndexByte(rest[1:], c)
			if end < 0 {
				if operators == 0 || quote != 0 && c != quote || number {
					return noBreakOut
				}
				return sure(strings.TrimFunc(rest[1:], func(r rune) bool { return r < 0x80 && isWordByte(byte(r)) }))
			}
			i, value, last = i+end+2, true, aText
		case value && quote != 0 && (strings.HasPrefix(rest, "@@") || strings.HasPrefix(rest, "@>")): // PostgreSQL
			i, operators, value = i+2, operators+1, false
		case isDigit(c) || c == '.' && len(rest) > 1 && isDigit(rest[1]): // behind it only a word of SQL can stand: 0or
			if value {
				return noBreakOut
			}
			i, value, last = i+len(leadingNumber.FindString(rest)), true, aNumber
		case wordLength(rest, "") > 0 || strings.IndexByte("$@.", c) >= 0:
			word := rest[:wordLength(rest, "")]
			if !strings.Contains(sqlJoins, " "+strings.ToLower(word)+" ") { // or@a
				word = rest[:wordLength(rest, ".$@")]
			}
			name := strings.ToLower(word)
			i += len(word)
			switch {
			case value && name == "end": // of a case
			case strings.Contains(sqlJoins, " "+name+" "):
				if operators == 0 && strings.Contains(sqlLater, " "+name+" ") { // Print'By'Find
					onlySQL = false
				}
				operators, value = operators+1, false
			case value:
				// SQL Server needs no ; between two statements: 'delete[users]--
				if quote != 0 && i < len(v) && strings.IndexByte("[(*@`'\"", v[i]) >= 0 && strings.Contains(sqlStatements, " "+name+" ") {
					return maybeCode
				}
				return noBreakOut
			case !strings.Contains(sqlBefore, " "+name+" "):
				value, last = true, aWord
				if len(name) == 1 || name[0] == '_' { // N'x'  _utf8'x'
					last = aText
				}
			}
		case c == ';': // a second statement
			i++
			for i < len(v) && strings.IndexByte("({[;!", v[i]) >= 0 {
				i++
			}
			word := v[i:][:wordLength(v[i:], "$.")]
			i += len(word)
			if strings.Contains(sqlStatements, " "+strings.ToLower(word)+" ") || word != "" && i < len(v) && strings.IndexByte("(=[`?", v[i]) >= 0 {
				return maybeCode
			}
			return noBreakOut
		case c == ')' || c == ']' || c == '}':
			i, value, last, depth = i+1, true, aWord, depth-1
		case c == '(' || c == '[' || c == '{':
			if value && (c == '{' || last == aNumber) { // 7(  a{
				return noBreakOut
			}
			i, value, depth = i+1, false, depth+1
		case strings.IndexByte("+-*/%^&|<>=!~", c) >= 0:
			if c == '*' && !value && v[i-1] == '(' { // count(*)
				value = true
			} else if value && c == '!' && (i+1 == len(v) || strings.IndexByte("=~<>", v[i+1]) < 0) {
				return noBreakOut
			} else if value {
				operators, value = operators+1, false
			}
			i++
		case strings.IndexByte("?:,", c) >= 0:
			onlySQL = onlySQL && c == ',' && depth > 0
			i, operators, value = i+1, operators+1, false
		case c <= ' ' || c == '\\': // \' where the application puts another \ in front
			i++
		default:
			return noBreakOut
		}
	}
	if quote == 0 && value && operators > 0 && (leadingNumber.MatchString(v) || leadingValue.MatchString(v)) {
		return maybeCode
	}
	return noBreakOut
}

var leadingNumber = regexp.MustCompile(`(?i)^(?:null|-?(?:0x[0-9a-f]+|\d+\.?\d*|\.\d+)(?:e\d+)?)`)

// leadingValue is a number or the name of a column, also in brackets.
var leadingValue = regexp.MustCompile(`(?i)^(?:\(*(?:null|true|false|-?(?:0x[0-9a-f]+|\d+\.?\d*|\.\d+)(?:e\d+)?)\)*|\(*(?:\w{1,20}\.)?(?:id|uid|user_?id|user_?name|user|login|name|nama|e?mail|passw(?:or)?d|pwd|pin|rowid|role|status)\b\)*)`)

// sqlJoins stand between two values, sqlBefore in front of one, sqlLater never directly behind the
// first quote.
const (
	sqlJoins      = " or and xor div mod like rlike regexp ilike similar glob match in is not between having union except intersect collate escape sounds as when then else where limit offset order group by procedure into from "
	sqlLater      = " then else as when by from into where order group limit offset procedure "
	sqlBefore     = " not binary distinct select all any some exists case values table interval typeof void new "
	sqlStatements = " select insert update delete replace merge drop alter create truncate rename call do exec execute set declare table values copy prepare handler shutdown begin commit rollback waitfor backup restore grant revoke use kill load with lock vacuum if while var let const return reindex analyze analyse attach detach pragma savepoint release abort listen unlisten notify reset discard explain show fetch raise cluster refresh comment security import reassign flush optimize check checksum install uninstall start stop change purge xa signal describe print raiserror throw goto dbcc reconfigure bulk disable enable deny revert restart "
)

// wordLength counts the letters, digits, _ and others at the start of s.
func wordLength(s, others string) int {
	for i := range len(s) {
		if c := s[i]; !isWordByte(c) && c != '_' && strings.IndexByte(others, c) < 0 {
			return i
		}
	}
	return len(s)
}
