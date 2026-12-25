package main

// Scripts in plain text, which have no signature: .bat, .cmd, .ps1, .vbs.

import (
	"bytes"
	"strings"
)

// batchMarks are first lines of scripts for the Windows command line that mean nothing
// anywhere else. Those with @ need it: a text may well start with "setlocal" or "cmd".
var batchMarks = []string{"@setlocal", "setlocal enable", "setlocal disable", "@cls", "@chcp ", "@pushd ", "@powershell", "@cmd ", "@cmd.exe"}

// isBatchMark takes a line as plainLine returns it.
func isBatchMark(line string) bool {
	if rest, found := strings.CutPrefix(strings.TrimPrefix(line, "@"), "echo o"); found { // and no sentence about it
		rest, off := strings.CutPrefix(rest, "ff")
		rest, on := strings.CutPrefix(rest, "n")
		rest = strings.TrimSpace(rest)
		return (off || on) && (rest == "" || strings.ContainsAny(rest[:1], "&|><%("))
	}
	return hasAnyPrefix(line, batchMarks...)
}

const batchLine = 200 // so much of a line is looked at

// plainLine returns a line in small letters, with single blanks and at most one @.
func plainLine(line []byte) string {
	text := strings.ToLower(strings.Join(strings.Fields(string(line[:min(len(line), batchLine)])), " "))
	if rest := strings.TrimLeft(text, "@ "); len(rest) < len(text) {
		return "@" + rest
	}
	return text
}

// startsBatch looks at the first line that does something.
func startsBatch(head []byte) bool {
	for line := range bytes.Lines(head) {
		text := plainLine(line)
		switch bare := strings.TrimPrefix(text, "@"); {
		case bare == "", bare == "cls", bare == "rem", hasAnyPrefix(bare, "rem ", "::", "title ", "color "):
			continue
		}
		return isBatchMark(text)
	}
	return false
}

// hidesBatch looks for such a line behind the start of a picture: the command line skips
// what it cannot read and goes on with the next line.
func hidesBatch(b []byte) bool {
	for len(b) > 0 {
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			return false
		}
		b = bytes.TrimLeft(b[i+1:], " \t\r\n")
		if len(b) == 0 || b[0] != '@' && b[0]|0x20 != 'e' && b[0]|0x20 != 's' {
			continue
		}
		line := b[:min(len(b), batchLine)]
		if end := bytes.IndexAny(line, "\r\n"); end >= 0 {
			line = line[:end]
		}
		if isBatchMark(plainLine(line)) {
			return true
		}
	}
	return false
}

// scriptCommands start a line of a script, in small letters and with single blanks.
var scriptCommands = []string{"cmd /", "cmd.exe /", "powershell ", "powershell.exe", "pwsh ", "xcopy ", "reg add ", "schtasks ", "certutil ",
	"bitsadmin ", "msiexec ", "mshta ", "rundll32 ", "regsvr32 ", "wscript ", "cscript ", "taskkill ", "shutdown /", "shutdown -",
	"net user ", "net localgroup "}

// scriptWords can stand anywhere in one. They belong to scripts and hardly to a sentence,
// and only count where a text is suspicious already.
var scriptWords = []string{"createobject(\"", "createobject (\"", "createobject( \"", "wscript.", "activexobject", "invoke-webrequest",
	"invoke-expression", "invoke-restmethod", "invoke-command", "new-object ", "start-process ", "set-executionpolicy", "-executionpolicy ",
	"[system.", "$env:", "frombase64string", "net.webclient", "cmd /c ", "cmd.exe /c "}

// looksLikeScript looks at the first 4 KB. It is no regular expression, because those cost
// a second for each megabyte of values made for that.
func looksLikeScript(text []byte) bool {
	lower := strings.ToLower(string(bytes.ReplaceAll(text[:min(len(text), 4<<10)], []byte{0}, nil)))
	for line := range strings.Lines(lower) {
		line = strings.TrimLeft(strings.Join(strings.Fields(line), " "), "@ ")
		if hasAnyPrefix(line, scriptCommands...) || hasAnyPrefix(line, "echo o", "setlocal") && isBatchMark("@"+line) {
			return true
		}
	}
	all := " " + strings.Join(strings.Fields(lower), " ")
	return hasWord(all, scriptWords) || callsDownload(all)
}

// callsDownload finds iwr 'http..., irm $x, iex (...) and ... | iex, the short names in
// PowerShell.
func callsDownload(text string) bool {
	for _, c := range []struct{ word, next string }{{"iwr ", "\"'$h-"}, {"irm ", "\"'$h-"}, {"iex ", "($&"}, {"iex(", ""}} {
		for from := 0; ; {
			i := strings.Index(text[from:], c.word)
			if i < 0 {
				break
			}
			at := from + i
			from = at + len(c.word)
			if before := text[at-1]; before != '_' && !isLetterOrDigit(before) && (c.next == "" || from < len(text) && strings.IndexByte(c.next, text[from]) >= 0) {
				return true
			}
		}
	}
	return strings.Contains(text, "| iex") || strings.Contains(text, "|iex")
}

func isLetterOrDigit(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
