package main

// Commands that need no second look: a separator and then a command with its own words behind
// it, which nobody writes by chance. CRS knows most programs of Windows only with a drive, a
// switch or a file behind them, and "net" not at all.

import (
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

const (
	commandFront = `(?:[;|&]|\$\()[\s\x0b("'@^]*`
	commandEnd   = `\s*(?:$|[;|&<>)"'\n#` + "`" + `])`
	windowsPath  = `(?:(?:[a-z]:|%\w+%|\\)[\w.\\ ()-]*\\)?` // C:\Windows\System32\
	windowsExe   = `(?:\.exe)?["']?\s+`
)

var windowsCommand = newQuickExpr(`(?i)` + commandFront + windowsPath + `(?:` + strings.Join([]string{
	`net1?` + windowsExe + `(?:user|localgroup|group|start|stop|view|share|use|accounts|config|session|statistics|computer|pause|continue)\b(?:` + commandEnd + `|\s+(?:/|\\\\|[a-z]:|"|[\w$.-]+` + commandEnd + `|[\w$."-]+\s+(?:[^\s\w]|/add|/del|\S+\s+/)))`,
	`(?:netsh` + windowsExe + `(?:wlan|firewall|advfirewall|interface|int|dump|http|winhttp|trace)|wmic` + windowsExe + `(?:/\w+|process|os|service|useraccount|qfe|product|computersystem|logicaldisk|startup|nicconfig|bios|cpu|share|group|path))\b`,
	`reg` + windowsExe + `(?:add|query|delete|save|export|copy|load|unload|restore|import|compare)\s+["']?(?:hk\w+|\\\\)`,
	`sc` + windowsExe + `(?:\\\\\S+\s+)?(?:query(?:ex)?|qc|create|config|start|stop|delete|sdshow|sdset|failure)(?:` + commandEnd + `|\s+[\w$.-]+(?:` + commandEnd + `|\s+\w+=)|\s+\w+=)`,
	`(?:quser|qwinsta|systeminfo|tasklist|ipconfig|getmac|driverquery|whoami|ver)(?:\.exe)?` + commandEnd, `query` + windowsExe + `(?:user|session|process|termserver)` + commandEnd,
	`route` + windowsExe + `(?:print|add|delete|change)(?:` + commandEnd + `|\s+\d)`, `arp` + windowsExe + `-\w`, `(?:schtasks|bitsadmin|taskkill|fsutil|icacls|vssadmin|wevtutil|cipher|nltest|msiexec|shutdown|bcdedit|wbadmin)` + windowsExe + `(?:/\w|delete\b|list\b|resize\b|cl\b|get-log\b|sl\b|dirty\b|create\b)`,
	`certutil` + windowsExe + `[-/]\w`, `(?:mshta|regsvr32|rundll32|cscript|wscript|installutil|msbuild|odbcconf|cmstp)` + windowsExe + `["']?(?:/|\w+:|\\\\|[\w.\\-]+\.(?:dll|sct|js|jse|vbs|vbe|wsf|hta|exe|xml|inf|ocx)\b)`,
	`start` + windowsExe + `(?:(?:/\w+|"[^"]*")\s+)*(?:[\w.\\:-]+\.(?:exe|bat|cmd|vbs|ps1|msi|scr|hta)\b|\\\\|https?://|(?:calc|cmd|notepad|powershell|mspaint|mshta|explorer)` + commandEnd + `)`,
	`(?:echo|type|dir|set|ver|whoami|copy)\b[^;|&<>]*>{1,2}\s*(?:[a-z]:\\|\\\\|%\w+%|[\w.\\-]*\.(?:txt|php|aspx?|jspx?|bat|cmd|vbs|ps1|exe|html?|js|log|config)\b)`,
	// with a file on a drive or in the network
	`(?:type|x?copy|robocopy|move|ren(?:ame)?|del|erase|rd|rmdir|md|mkdir|dir|cd|more|findstr|attrib|takeown|expand|mklink|curl)` + windowsExe + `(?:/\w+\s+|"[^"]*"\s+)*["']?(?:[a-z]:\\|\\\\[\w.$-]|%\w+%\\)`,
	`(?:powershell|pwsh)` + windowsExe + `(?:[-/]\w|["'&({]|\w+-\w|i(?:ex|wr|rm)\b)`, `cmd` + windowsExe + `/[ckr]\b`,
	`(?:timeout|waitfor)` + windowsExe + `(?:/t\s+)?\d+(?:\s+/\w+)?` + commandEnd,
}, "|") + `)`)

// certainWindows also reads commands with signs between the letters, which cmd.exe ignores:
// n^et us^er  n""et user
func certainWindows(v string) bool {
	if !hasSeparator(v) {
		return false
	}
	if windowsCommand.matches(v) {
		return true
	}
	if strings.IndexByte(v, '^') >= 0 || strings.Contains(v, `""`) {
		return windowsCommand.matches(windowsNoise.Replace(v))
	}
	return false
}

// hasSeparator: could there be a second command?
func hasSeparator(v string) bool {
	return strings.IndexByte(v, ';') >= 0 || strings.IndexByte(v, '|') >= 0 || strings.IndexByte(v, '&') >= 0 || strings.IndexByte(v, '(') >= 0
}

func certainShell(v string) bool {
	return shellWords.matches(v) && (shellCommand.matches(v) || startedCommand.matches(v))
}

// shellWords is quick: one of these is in everything that the two find.
var shellWords = newQuickExpr(`sleep|ps|time|env|sudo|nohup|setsid|nice|command|exec|find|ssh|scp|-[cer]`)

var windowsNoise = strings.NewReplacer("^", "", `""`, "")

// shellCommand: programs that CRS only knows with other words behind them.
var shellCommand = newQuickExpr(unixFront + `(?:sleep\s+[\d.]+[smh]?|ps\s+(?:aux\w*|-ef|-e|-aux\w*|ax)|usleep\s+\d+)\s*(?:$|[;|&<>)\n#` + "`" + `])`)

// startedCommand: a program that starts another one, or runs what stands behind it. Many of these
// are words of a text: "Kucing & nice cat toys", "Harga; time id 5", "`time ls` measures", "ssh
// git@..." on a line of its own. So a new line is no front here, nor is a ` in a text, and what stands
// behind the second program has to look like an option or a file.
var startedCommand = newQuickExpr("(?:(?:[;|&]|\\$\\(|^[^\\s`]*`)[ \\t]*(?:/[\\w/.]*/)?)" + `(?:(?:(?:time|env|sudo|nohup|setsid|nice|command|exec)\s+(?:-\w+\s+)*(?:\w+=\S*\s+)*)+(?:/[\w/.]*/)?(?:id|whoami|uname|ls|ps|pwd|cat|sh|bash|netstat|ifconfig|hostname|wget|curl|nc)` +
	`(?:\s+(?:-{1,2}\w|[^\s;|&]*(?:[/~*$]|\.\w))[^;|&\n]*)?\s*(?:$|[;|&<>)\n#]|` + "`(?:$|[^\\s.,:;!?)]))" + `|(?:python|perl|php|ruby|node|lua)[\d.]*\s+-[cer]\s*['"\w$]|find\s+[/~.]\S*\s+-(?:name|type|perm|exec|user|size|maxdepth|delete)\b|` +
	`(?:ssh|scp)\s+(?:-\w+\s+(?:[^\s@]+\s+)?)+[\w.-]+@[\w.-]+|scp\s+[~.]{0,2}/\S+\s+\S*[@:])`)

// programCode in the name of a program or in the Referer is there to be written into a log
// file and then run, or for a page that prints it. No browser and no library has any.
var programCode = newQuickExpr(`(?is)<\?(?:php\b|=|\s)|<%[=@]?.*%>|<!--\s*#\s*(?:exec|include|echo|config|printenv)\b|` +
	`\{\{.*(?:\d\s*\*\s*'?\d|__|\bconfig\b|\bself\b|\brequest\b|constructor|\|\s*\w+|\().*\}\}|[#$*]\{\s*(?:\d+\s*\*\s*\d+|T\s*\(|new\s|@)|` +
	`\b__import__\s*\(|\brequire\s*\(\s*['"]child_process|\bphp://(?:filter|input)|^rO0AB[A-Za-z0-9+/]{2}|\b[OC]:\d+:"[\w\\]+":\d+:\{|` +
	"(?:^|[;|&(])\\s*(?:`|\\$\\()\\s*(?:id|whoami|uname|ls|cat|curl|wget|ping|nslookup|sleep|touch|echo|bash|sh)\\b[^`)]*[`)]")

const unixFront = `(?:[;|&\n` + "`" + `]|\$\()\s*(?:/[\w/.]*/)?`

// unixLine is a command of Unix with what it needs, also in places where semicolons and & are
// ordinary signs: in the name of a program and in a cookie with several values.
var unixLine = newQuickExpr(unixFront + `(?:` + strings.Join([]string{
	`(?:wget|curl|lwp-download|fetch|ftp|nc|ncat|netcat|telnet|ssh|socat|ping6?|nslookup|dig|host|traceroute)\s+(?:-{1,2}\w\S*\s+(?:\d+\s+)?)*["']?(?:(?:https?|ftp|dict|gopher|tcp)[:%]|\d{1,3}\.\d{1,3}\.|[\w.-]+\.[a-z]{2,}\b)`,
	`(?:cat|tac|head|tail|less|more|nl|od|xxd|strings|sort|rev|grep|sed|awk|cut|base64|rm|cp|mv|ln|touch|mkdir|chmod|chown|ls|find|tar|dd|tee|source|stat|file|vi|vim|nano|echo|printf)\s+(?:[^;|&<>\n]{0,200}\s)?["']?(?:/(?:etc|bin|usr|var|tmp|proc|home|root|dev|opt|srv|sys)\b|~/|\.\./|\$\{?\w|\S*\*)`,
	`(?:ba|z|k|c|da)?sh\s+(?:-[a-z]+\b|/)`, `(?:python|perl|php|ruby|node|lua)[\d.]*\s+-[a-z]\b`, `rm\s+-[a-zA-Z]*[rf]`, `chmod\s+[0-7]{3,4}\s`, `chmod\s+[ugoa]*[+][rwxs]+\s`, `uname\s+-\w`, `ls\s+-\w+`,
	`(?:echo|printf)\s[^;|&<>\n]*(?:>{1,2}\s*[/\w]|\|\s*(?:ba)?sh\b)`,
	`(?:netstat|crontab|df|du|lsof|nc|ncat|base64|service|ip6?tables)\s+-{1,2}[a-z]`, `kill(?:all)?\s+-(?:\d|[a-z])`, `eval\s+["']?[$` + "`" + `]`, `awk\s+'?(?:BEGIN\b|\{)`, `[a-z]\w*\$\{?IFS\b`,
}, "|") + `)`)

// unixWord is a command without anything. "; id;" is also the language in the name of old
// browsers, so this is only for cookies.
var unixWord = newQuickExpr(`(?:[;|\n` + "`" + `]|&&|\$\()\s*(?:/[\w/.]*/)?(?:id|whoami|uname|ls|pwd|hostname|ifconfig|netstat|env|printenv|reboot|poweroff|uptime)\s*(?:$|\||&&|[)` + "`" + `]|;\s*(?:$|[a-z/]+\s*(?:$|[-/;|])))`)

// directEvidence: these programs do nothing without a file or an option behind them, but are
// names of fields: {"base64":"..."}. A session of Supabase begins with "base64-", and
// docker-compose.yml is the name of a file.
func directEvidence(v string) bool { return !toolAlone.matches(v) }

var toolAlone = newQuickExpr(`^(?:json\.(?:[\w-]+\.)*)?(?:base(?:32|64)(?:[-_][\w=-]*)?|mktemp|realpath|gunzip|losetup|telnet|ansible|useradd|userdel)$|^[\w-]+\.(?:ya?ml|json|toml|md|txt)$`)

// wellKnown is what an operator finds without its expression (tunedRules).
var wellKnown = map[string]func(string) bool{
	"rxWindowsOrKnown": certainWindows, "rxShellOrKnown": certainShell, "rxNoSQLOrScript": mongoScript,
}

type textSigns uint8

const (
	noSigns textSigns = iota + 1
	someSigns
)

// plainByte: with nothing but these, no function in wellKnown finds anything.
var plainByte = func() (t [256]bool) {
	for c := range 256 {
		t[c] = c >= 0x80 || isLetter(byte(c)) || c >= '0' && c <= '9' || strings.IndexByte("._-:/@#", byte(c)) >= 0
	}
	return t
}()

// hasSigns is asked once for each text. Most names in JSON, codes and dates have none.
func (t *quickText) hasSigns() bool {
	if t.signs == 0 {
		t.signs = noSigns
		for i := range len(t.text) {
			if !plainByte[t.text[i]] {
				t.signs = someSigns
				break
			}
		}
	}
	return t.signs == someSigns
}

// knownOperator is a confirmed operator with a second way to say yes.
type knownOperator struct {
	confirmedOperator
	known func(string) bool
}

func (o *knownOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if o.known(value) {
		tx.CaptureField(0, value)
		return true
	}
	return o.confirmedOperator.Evaluate(tx, value)
}
