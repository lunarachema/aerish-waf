package main

// upload_check: does an uploaded file contain what its name says? Off unless the site
// switches it on. Only the first 64 KB of each file are looked at, on their way through.
//
// A file can come in a form (here), as the whole body (uploadraw.go), or in base64 as the
// value of a JSON or form field (uploadencoded.go, uploadbeside.go).
//
// What it cannot see: files inside archives, a disk image (DMG) that names itself only at
// its end, an installer (MSI) whose directory comes later than 64 KB (a document for the
// check), a real picture or PDF with something else appended, base64 in XML, and files in
// WebSocket or gRPC messages. A script that is called .txt is a text, unless its first line
// gives it away (#!/, <?php, @echo off). It is no virus scanner.

import (
	"bytes"
	"mime"
	"regexp"
	"strings"
	"unicode"
)

type uploadCheckCfg struct {
	Mode          string    `json:"mode"`  // off | monitor | block; missing = off
	Allow         *[]string `json:"allow"` // extensions; missing or empty = every kind of file but programs
	BlockArchives bool      `json:"block_archives"`
}

type uploadRules struct {
	block         bool
	allow         map[string]bool // nil = everything but programs
	blockArchives bool
}

const uploadRulePrefix = "upload:"

// uploadProblem is why a file is refused. detail has only words of ours, never the name.
type uploadProblem struct{ rule, detail string }

func compileUploadCheck(cfg uploadCheckCfg, engine string, report reportFunc) *uploadRules {
	u := &uploadRules{blockArchives: cfg.BlockArchives}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "off":
		return nil
	case "block":
		u.block = !strings.EqualFold(engine, "DetectionOnly")
	case "monitor":
	default:
		report("upload_check.mode", "Unknown mode: "+cfg.Mode+". Uploads are not checked.")
		return nil
	}
	if strings.EqualFold(engine, "Off") {
		report("upload_check.mode", "The protection of this site is off, so uploads are not checked.")
		return nil
	}
	if cfg.Allow == nil || len(*cfg.Allow) == 0 {
		return u
	}
	u.allow = map[string]bool{}
	for i, entry := range *cfg.Allow {
		ext := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(entry), "."))
		if ext == "" || strings.ContainsAny(ext, "./*, ") {
			report.at("upload_check", i, "allow")("Not a file extension: " + entry + ". Write for example pdf.")
			continue
		}
		u.allow[ext] = true
	}
	u.warn(report)
	return u
}

func (u *uploadRules) warn(report reportFunc) {
	if len(u.allow) == 0 {
		report("upload_check.allow", "No entry of this list can be used, so every upload is refused.")
	}
	for ext := range u.allow {
		if programExtensions[ext] {
			report("upload_check.allow", "Programs are allowed: "+ext+". Only do this when nobody can open the uploaded files on the web server.")
		}
	}
}

// ---- Names -------------------------------------------------------------------------------

// programExtensions run when somebody opens them, or on a web server.
var programExtensions = wordSet("exe dll scr com cpl msi msp bat cmd ps1 psm1 vbs vbe wsf hta pif lnk jar war apk class " +
	"php php3 php4 php5 php7 php8 phtml phar pht asp aspx ashx asmx asa jsp jspx cfm cgi sh elf")

// hiddenPrograms are those that also count in the middle of a name. Left out is what is
// ordinary there, such as "toko.com.pdf".
var hiddenPrograms = wordSet("exe dll scr msi bat cmd ps1 vbs hta jar apk php php3 php4 php5 php7 php8 phtml phar asp aspx jsp jspx cgi")

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// splitFileName returns the extensions of a name, all in lower case. The last one is the
// extension that counts.
func splitFileName(name string) []string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.ToLower(strings.TrimRight(name, ". "))
	parts := strings.Split(name, ".")
	return parts[1:]
}

// badName reports names made to mislead a person or a web server.
func badName(name string) string {
	lower := strings.ToLower(name)
	for _, c := range []byte(name) {
		if c < 0x20 || c == 0x7f {
			return "control character in the file name"
		}
	}
	switch {
	case strings.Contains(lower, "%00"):
		return "control character in the file name"
	case strings.Contains(name, "\u202e"), strings.Contains(name, "\u202d"):
		return "file name that is displayed backwards"
	case strings.HasSuffix(strings.TrimRight(name, " "), "."):
		return "dot at the end of the file name"
	case strings.Contains(lower, "::$"):
		return "file name with a hidden part"
	}
	exts := splitFileName(name)
	if len(exts) == 0 {
		return ""
	}
	for _, ext := range exts[:len(exts)-1] {
		if hiddenPrograms[strings.TrimSpace(ext)] {
			return "program hidden behind a second extension"
		}
	}
	if last := exts[len(exts)-1]; len(exts) > 1 && programExtensions[last] && knownExtensions[exts[len(exts)-2]] {
		return "program hidden behind a second extension"
	}
	return ""
}

// ---- Content -----------------------------------------------------------------------------

// smallFile: too short to say what it should have been.
const smallFile = 16

// claimedTypes are the extensions that belong to a declared Content-Type.
var claimedTypes = map[string]string{
	"image/jpeg": "jpg", "image/jpg": "jpg", "image/pjpeg": "jpg", "image/png": "png", "image/x-png": "png", "image/gif": "gif",
	"image/webp": "webp", "image/bmp": "bmp", "image/x-ms-bmp": "bmp", "image/tiff": "tiff", "image/heic": "heic", "image/heif": "heif",
	"image/avif": "avif", "image/svg+xml": "svg", "image/svg+xml-compressed": "svgz", "image/x-emz": "emz", "image/x-wmz": "wmz", "image/x-icon": "ico", "image/vnd.microsoft.icon": "ico",
	"application/pdf": "pdf", "application/x-pdf": "pdf", "application/zip": "zip",
	"video/mp4": "mp4", "video/quicktime": "mov", "video/webm": "webm", "video/x-msvideo": "avi", "video/avi": "avi", "video/x-matroska": "mkv",
	"audio/mpeg": "mp3", "audio/mp4": "m4a", "audio/wav": "wav", "audio/x-wav": "wav", "audio/wave": "wav", "audio/ogg": "ogg",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   "docx",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         "xlsx",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
}

// anyPicture stands for image/..., audio/... and video/... types that are not in the list.
// Some of them are made of text, so only what surely is something else is refused.
const anyPicture = "*"

func claimOfType(media string) string {
	if ext := claimedTypes[media]; ext != "" {
		return ext
	}
	if hasAnyPrefix(media, "image/", "audio/", "video/") {
		return anyPicture
	}
	return ""
}

// content is what the start of a file says about it.
type content struct {
	real   *fileType // nil = text, or a format we do not know
	text   bool      // without a known type, but readable
	markup bool      // text that starts with <
	script bool      // text with words of a script
	armor  bool      // text that starts like a certificate or a signature: -----BEGIN
	pdf    bool      // %PDF- comes a few bytes later, as some programs write it; with text it may also be about PDF
	empty  bool
	tiny   bool // too short to judge
}

// pdfText is what a PDF without compression shows on its pages: (Rapat IRM hari Senin) Tj.
var pdfText = regexp.MustCompile(`\((?:[^()\\\r\n]|\\.)*\)`)

func contentOf(start []byte) content {
	c := content{real: fileTypeOf(start), tiny: len(start) < smallFile}
	first := start[:min(len(start), 4<<10)]
	switch {
	case c.real == nil:
	case c.real.kind != kindImage && c.real.kind != kindMedia && c.real.name != "pdf":
		return c
	case c.real.name == "pdf" && !looksLikeText(start):
		return c
	case hidesBatch(start): // the command line can run it as well
		c.real = fileTypes["bat"]
		return c
	case c.real.name == "pdf" && bytes.Contains(start, []byte(" obj")) && !looksLikeScript(pdfText.ReplaceAll(first, nil)):
		return c
	case c.real.name != "pdf" && (c.tiny || bytes.IndexByte(first, 0) >= 0 || !mostlyText(first)):
		return c
	}
	c.real = nil // or only a few bytes of it, in front of a text
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(start, utf8BOM), " \t\r\n")
	switch {
	case len(trimmed) == 0:
		c.empty = len(start) < 4<<10
		c.text = !c.empty // something may follow so many blanks
		return c
	case looksLikeText(start), !c.tiny && mostlyText(first):
		c.text = true
	default:
		if wide := utf16Text(first); wide != nil {
			c.text, trimmed = true, wide
		}
	}
	if c.text {
		c.markup, c.armor, c.script = at(trimmed, 0, "<"), at(trimmed, 0, "-----BEGIN "), looksLikeScript(trimmed)
	}
	if !c.script && !at(start, 0, "%PDF-") && bytes.Contains(start[:min(len(start), 1<<10)], []byte("%PDF-")) {
		c.pdf = !hidesBatch(start)
	}
	if !c.pdf && !c.text && hidesBatch(start) {
		return content{real: fileTypes["bat"]}
	}
	return c
}

// harmless: nobody is hurt when such a file has another name.
func (c content) harmless() bool {
	return c.pdf && !c.text || c.real != nil && (c.real.kind == kindImage || c.real.kind == kindMedia || c.real.kind == kindDocument)
}

// known: the content is something for sure.
func (c content) known() bool { return c.real != nil || c.pdf && !c.text || c.script }

// fits reports whether the content can belong to the extension. Whatever is not known
// for sure fits.
func (c content) fits(ext string) bool {
	switch {
	case c.empty, c.pdf && ext == "pdf":
		return true
	case ext == anyPicture:
		return !c.script && (c.real == nil || c.real.kind != kindArchive && c.real.kind != kindProgram && c.real.name != "html")
	case c.text:
		return !neverText[ext] && (ext != "svg" || c.markup)
	case c.real == nil:
		return !alwaysSigned[ext] || c.tiny
	case contains(c.real.exts, ext), !knownExtensions[ext]:
		return true
	}
	return (c.real.kind == kindImage || c.real.kind == kindMedia) && kindOfExtension(ext) == c.real.kind
}

// middle: a later piece of a file with these names can start like this.
func (c content) middle(claims []string) bool {
	if c.real != nil || c.script {
		return false
	}
	return !c.text || !onlyPictures(claims)
}

func (c content) String() string {
	switch {
	case c.real != nil:
		return "content " + c.real.name
	case c.text:
		return "plain text"
	case c.pdf:
		return "content pdf"
	}
	return "unknown content"
}

// isSource: a program that is written as text.
func (c content) isSource() bool {
	return c.real != nil && contains([]string{"php", "jsp", "sh", "bat"}, c.real.name)
}

// checkPiece judges one file. names is empty for a body that is one file without a name.
// later: it is a later piece of a file, and those start anywhere.
func (u *uploadRules) checkPiece(names []string, contentType string, start []byte, later bool) *uploadProblem {
	media, _ := mediaType(contentType)
	declared := claimOfType(media)
	var claims []string
	for _, name := range names {
		if exts := splitFileName(name); len(exts) > 0 {
			claims = append(claims, exts[len(exts)-1])
		}
	}
	c := contentOf(start)
	if c.text && expectsNoText(claims, declared) {
		if inside := encodedFile(start); inside != nil {
			c, start = contentOf(inside), inside
		}
	}
	if later && c.real != nil && !surely(c.real, start) {
		c = content{} // two bytes that look like a format, in the middle of another
	}
	if no := u.program(names, claims, c.real); no != nil {
		return no
	}
	if later && c.middle(append(claims, declared)) {
		return nil
	}
	if u.blockArchives && c.real != nil && c.real.kind == kindArchive {
		return &uploadProblem{uploadRulePrefix + "not_allowed", "archive (" + c.real.name + ")"}
	}
	if no := u.notAllowed(len(names) > 0 || c.script && declared == "", claims, c); no != nil {
		return no
	}
	if declared != "" {
		claims = append(claims, declared)
	}
	for _, ext := range claims {
		if !c.fits(ext) {
			return wrongContent(c, ext)
		}
	}
	return nil
}

func wrongContent(c content, ext string) *uploadProblem {
	if ext == anyPicture {
		return &uploadProblem{uploadRulePrefix + "mismatch", c.String() + " in a picture, sound or film"}
	}
	return &uploadProblem{uploadRulePrefix + "mismatch", c.String() + " in a file for ." + shownExtension(ext)}
}

// expectsNoText: nothing that is said about the file allows a text.
func expectsNoText(claims []string, declared string) bool {
	for _, ext := range claims {
		if !neverText[ext] {
			return false
		}
	}
	return declared == "" || declared == anyPicture || neverText[declared]
}

// onlyPictures: all names are those of compressed pictures, sound or films. Without
// compression a piece of them can look like a text.
func onlyPictures(claims []string) bool {
	found := false
	for _, ext := range claims {
		switch {
		case ext == "":
			continue
		case kindOfExtension(ext) == kindOther, contains([]string{"wav", "tif", "tiff", "bmp", "dib", "ico", "cur"}, ext):
			return false
		}
		found = true
	}
	return found
}

func (u *uploadRules) program(names, claims []string, real *fileType) *uploadProblem {
	if real != nil && real.kind == kindProgram && !u.lists(real) {
		return &uploadProblem{uploadRulePrefix + "executable", "program (" + real.name + ")"}
	}
	for _, name := range names {
		if why := badName(name); why != "" {
			return &uploadProblem{uploadRulePrefix + "name", why}
		}
	}
	for _, ext := range claims {
		if programExtensions[ext] && !u.allow[ext] {
			return &uploadProblem{uploadRulePrefix + "executable", "extension of a program (." + ext + ")"}
		}
	}
	return nil
}

// lists reports whether the owner allows this type by name.
func (u *uploadRules) lists(t *fileType) bool {
	for _, ext := range t.exts {
		if u.allow[ext] {
			return true
		}
	}
	return false
}

func (u *uploadRules) notAllowed(named bool, claims []string, c content) *uploadProblem {
	if u.allow == nil {
		return nil
	}
	real, listed := c.real, false
	if c.pdf && (!c.text || contains(claims, "pdf")) {
		real = fileTypes["pdf"]
	}
	for _, ext := range claims {
		if !u.allowsExtension(ext) {
			return &uploadProblem{uploadRulePrefix + "not_allowed", "extension ." + shownExtension(ext)}
		}
		listed = true
		if real == nil && !c.fits(ext) {
			return &uploadProblem{uploadRulePrefix + "not_allowed", c.String() + " in a file for ." + shownExtension(ext)}
		}
		if !knownExtensions[ext] {
			return nil // a format we do not know, which the owner wants
		}
	}
	switch {
	case real != nil && !u.lists(real):
		return &uploadProblem{uploadRulePrefix + "not_allowed", c.String()}
	case real == nil && named && !listed && !c.empty:
		return &uploadProblem{uploadRulePrefix + "not_allowed", "file without extension"}
	}
	return nil
}

// allowsExtension: who allows jpg means jpeg as well.
func (u *uploadRules) allowsExtension(ext string) bool {
	if u.allow[ext] {
		return true
	}
	for _, same := range [][]string{{"jpg", "jpeg", "jpe", "jfif"}, {"tif", "tiff"}, {"htm", "html"}, {"heic", "heif"}} {
		if contains(same, ext) {
			for _, other := range same {
				if u.allow[other] {
					return true
				}
			}
		}
	}
	return false
}

func kindOfExtension(ext string) fileKind {
	for _, t := range fileTypes {
		if contains(t.exts, ext) && (t.kind == kindImage || t.kind == kindMedia) {
			return t.kind
		}
	}
	return kindOther
}

// shownExtension keeps what a visitor made up out of the log.
func shownExtension(ext string) string {
	if knownExtensions[ext] || programExtensions[ext] {
		return ext
	}
	return "(other)"
}

// ---- On the way through ------------------------------------------------------------------

// uploadedFile collects the start of one part of a form.
type uploadedFile struct {
	rules       *uploadRules
	names       []string
	contentType string
	base64      bool // some servers decode such a part
	later       bool // a later piece of a file
	start       []byte
}

// take returns true when it wants no more.
func (f *uploadedFile) take(data []byte) (full bool) {
	f.start = append(f.start, data[:min(len(data), fileStart-len(f.start))]...)
	return len(f.start) == fileStart
}

func (f *uploadedFile) judge() *uploadProblem {
	start := f.start
	if f.base64 {
		plain := decodeBase64(string(start), fileStart, base64Usual)
		switch c := contentOf(plain); {
		case len(plain) > 0 && isPureBase64(string(start)):
			start = plain
		case c.real != nil && surely(c.real, plain):
			if no := f.rules.program(nil, nil, c.real); no != nil {
				return no
			}
		}
	}
	return f.rules.checkPiece(f.names, f.contentType, start, f.later)
}

// unnamed: only a field beside it can say what the file should be, as with the name "blob"
// that browsers give.
func (f *uploadedFile) unnamed(c content) bool {
	for _, name := range f.names {
		if lastExtension(name) != "" {
			return false
		}
	}
	if media, _ := mediaType(f.contentType); media != "" && media != "application/octet-stream" {
		return false
	}
	return c.text && !startsJSON.Match(f.start) || c.known() && !c.harmless() && (c.real == nil || surely(c.real, f.start))
}

// otherReadings adds the names that some servers read where others see quotes or codes:
// 'foto.jpg' in PHP, =?utf-8?b?...?= and %66oto.jpg.
func otherReadings(names []string) []string {
	known := map[string]bool{"": true}
	for _, name := range names {
		known[name] = true
	}
	for _, name := range names {
		for _, other := range []string{strings.Trim(name, "'"), decodePercent(name, false), decodedWord(name)} {
			if known[other] || strings.ContainsFunc(other, unicode.IsControl) {
				continue // "Diskon 50%12.12.jpg" is written that way
			}
			known[other] = true
			names = append(names, other)
		}
	}
	return names
}

func decodedWord(name string) string {
	if !strings.HasPrefix(name, "=?") {
		return ""
	}
	plain, err := new(mime.WordDecoder).DecodeHeader(name)
	if err != nil {
		return ""
	}
	return plain
}
