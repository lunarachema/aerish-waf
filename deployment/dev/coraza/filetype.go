package main

// What a file really is, judged by its first bytes and never by its name.

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf8"
)

// fileStart is how much of a file is looked at: an ISO image names itself at 32769.
const fileStart = 64 << 10

// fileKind groups formats that people mix up without bad intent: a phone saves a WebP
// photo as .jpg, a recorder writes MP4 into .mov.
type fileKind int

const (
	kindOther fileKind = iota
	kindImage
	kindMedia
	kindArchive
	kindDocument
	kindPage    // HTML and SVG: a browser runs what is inside
	kindProgram // runs on a computer or on the web server
)

type fileType struct {
	name string
	kind fileKind
	exts []string // names under which such a file may come
}

// fileTypes lists every format the engine recognises. iso stands for all disk images.
var fileTypes = map[string]*fileType{}

func init() {
	for _, t := range []fileType{
		{"jpg", kindImage, []string{"jpg", "jpeg", "jpe", "jfif", "mpo"}},
		{"png", kindImage, []string{"png", "apng", "ico"}},
		{"gif", kindImage, []string{"gif"}},
		{"webp", kindImage, []string{"webp"}},
		{"bmp", kindImage, []string{"bmp", "dib"}},
		{"tiff", kindImage, []string{"tif", "tiff"}},
		{"ico", kindImage, []string{"ico", "cur"}},
		{"heic", kindImage, []string{"heic", "heif", "avif"}},
		{"mp3", kindMedia, []string{"mp3", "mpga"}},
		{"aac", kindMedia, []string{"aac"}},
		{"mp4", kindMedia, []string{"mp4", "m4a", "m4v", "m4b", "3gp", "3g2"}},
		{"mov", kindMedia, []string{"mov", "qt"}},
		{"avi", kindMedia, []string{"avi"}},
		{"mkv", kindMedia, []string{"mkv", "webm", "mka"}},
		{"wav", kindMedia, []string{"wav"}},
		{"ogg", kindMedia, []string{"ogg", "oga", "ogv", "opus"}},
		{"flac", kindMedia, []string{"flac"}},
		{"pdf", kindDocument, []string{"pdf", "ai"}},
		// Old Office files, and new ones with a password.
		{"ole", kindDocument, []string{"doc", "dot", "xls", "xlt", "xla", "ppt", "pps", "pot", "msg", "vsd", "pub",
			"docx", "docm", "xlsx", "xlsm", "xlsb", "pptx", "pptm"}},
		{"ooxml", kindDocument, []string{"docx", "docm", "dotx", "xlsx", "xlsm", "xltx", "xlsb", "pptx", "pptm", "ppsx", "potx", "vsdx",
			"doc", "xls", "ppt", "zip"}},
		{"odf", kindDocument, []string{"odt", "ods", "odp", "odg", "odf", "ott", "ots", "otp", "epub", "zip"}},
		{"sqlite", kindOther, []string{"sqlite", "sqlite3", "db", "db3"}},
		{"zip", kindArchive, []string{"zip", "zipx"}},
		{"rar", kindArchive, []string{"rar"}},
		{"7z", kindArchive, []string{"7z"}},
		{"gz", kindArchive, []string{"gz", "tgz", "svgz", "emz", "wmz"}},
		{"bz2", kindArchive, []string{"bz2", "tbz", "tbz2"}},
		{"xz", kindArchive, []string{"xz", "txz"}},
		{"tar", kindArchive, []string{"tar"}},
		{"iso", kindArchive, []string{"iso", "img", "vhd", "vhdx"}},
		{"cab", kindArchive, []string{"cab"}},
		{"dmg", kindArchive, []string{"dmg"}},
		{"html", kindPage, []string{"html", "htm", "xhtml", "mht", "xls", "doc", "txt", "xml"}}, // web programs export tables as .xls
		{"svg", kindPage, []string{"svg", "xml", "txt"}},
		{"exe", kindProgram, []string{"exe", "dll", "scr", "sys", "ocx", "cpl", "com"}},
		{"elf", kindProgram, []string{"elf", "so", "bin", "o"}},
		{"macho", kindProgram, []string{"dylib", "bin", "o"}},
		{"msi", kindProgram, []string{"msi", "msp"}},
		{"class", kindProgram, []string{"class"}},
		{"wasm", kindProgram, []string{"wasm"}},
		{"jar", kindProgram, []string{"jar", "war", "ear", "aar"}},
		{"apk", kindProgram, []string{"apk", "aab", "xapk"}},
		{"lnk", kindProgram, []string{"lnk"}},
		{"php", kindProgram, []string{"php", "phtml", "phar", "php3", "php4", "php5", "php7", "php8", "pht", "inc"}},
		{"jsp", kindProgram, []string{"jsp", "jspx", "asp", "aspx", "ascx", "asa", "cer"}},
		{"sh", kindProgram, []string{"sh", "bash", "zsh", "py", "pl", "rb", "cgi", "ksh"}},
		{"bat", kindProgram, []string{"bat", "cmd"}},
	} {
		fileTypes[t.name] = &t
		for _, ext := range t.exts {
			knownExtensions[ext] = true
		}
	}
	for _, ext := range strings.Fields("txt csv tsv json md log rtf ini yaml yml ps1 vbs") {
		knownExtensions[ext] = true
	}
	// These say nothing about the content.
	for _, ext := range []string{"bin", "o", "img", "db"} {
		delete(knownExtensions, ext)
	}
}

// knownExtensions belong to a format or to plain text. A file with another extension, for
// example a raw photo of a camera, is never called a mismatch.
var knownExtensions = map[string]bool{}

// alwaysSigned are extensions whose files always start in a way we know. Bytes that are
// neither that nor text do not belong under such a name.
var alwaysSigned = map[string]bool{
	"jpg": true, "jpeg": true, "png": true, "gif": true, "webp": true, "bmp": true, "heic": true, "avif": true,
	"jpe": true, "jfif": true, "heif": true, "tif": true, "tiff": true,
	"pdf": true, "docx": true, "xlsx": true, "pptx": true, "odt": true, "ods": true, "odp": true,
	"zip": true, "rar": true, "7z": true, "gz": true,
}

// neverText are extensions of formats that are not made of plain text. A script for the
// command line has no signature, but it is text, and that gives it away under these names.
// Not in the list: doc, xls and ppt, because programs write tables and pages as those.
var neverText = wordSet("jpg jpeg jpe jfif mpo png apng gif webp bmp dib tif tiff ico cur heic heif avif " +
	"mp3 mpga aac mp4 m4a m4v m4b 3gp 3g2 mov qt avi mkv webm mka wav ogg oga ogv opus flac " +
	"pdf docx docm dotx xlsx xlsm xltx xlsb pptx pptm ppsx potx vsdx odt ods odp odg odf ott ots otp epub " +
	"zip zipx rar 7z gz tgz svgz bz2 tbz tbz2 xz txz tar iso cab dmg sqlite sqlite3")

var signatures = []struct{ start, name string }{
	{"\x89PNG\r\n\x1a\n", "png"}, {"\xff\xd8\xff", "jpg"}, {"GIF87a", "gif"}, {"GIF89a", "gif"},
	{"II*\x00", "tiff"}, {"MM\x00*", "tiff"}, {"II+\x00", "tiff"}, {"MM\x00+", "tiff"},
	{"Rar!\x1a\x07", "rar"}, {"7z\xbc\xaf\x27\x1c", "7z"}, {"\x1f\x8b\x08", "gz"}, {"\xfd7zXZ\x00", "xz"},
	{"MSCF\x00\x00\x00\x00", "cab"}, {"encrcdsa", "dmg"}, {"\x78\x01\x73\x0d\x62\x62\x60", "dmg"},
	{"\x7fELF", "elf"}, {"\xfe\xed\xfa\xce", "macho"}, {"\xfe\xed\xfa\xcf", "macho"},
	{"\xce\xfa\xed\xfe", "macho"}, {"\xcf\xfa\xed\xfe", "macho"}, {"\x00asm", "wasm"},
	{"L\x00\x00\x00\x01\x14\x02\x00", "lnk"}, {"SQLite format 3\x00", "sqlite"},
	{"vhdxfile", "iso"}, {"conectix", "iso"}, // disk images as well
	{"\x1a\x45\xdf\xa3", "mkv"}, {"OggS", "ogg"}, {"fLaC", "flac"}, {"ID3", "mp3"},
	{"\xff\xfb", "mp3"}, {"\xff\xfa", "mp3"}, {"\xff\xf3", "mp3"}, {"\xff\xf2", "mp3"}, {"\xff\xf1", "aac"}, {"\xff\xf9", "aac"},
}

// fileTypeOf returns nil for text and for formats it does not know. start is the
// beginning of the file, at most fileStart bytes.
func fileTypeOf(start []byte) *fileType {
	t := typeAtStart(start)
	if t != nil && t.kind == kindProgram {
		return t
	}
	// These leave their beginning free, so that anything can stand there.
	switch {
	case at(start, 32769, "CD001"), at(start, 32769, "BEA01"):
		return fileTypes["iso"]
	case at(start, 257, "ustar\x00"), at(start, 257, "ustar  "):
		return fileTypes["tar"]
	}
	return t
}

func typeAtStart(start []byte) *fileType {
	if at(start, 0, "%PDF-") {
		return fileTypes["pdf"]
	}
	if looksLikeText(start) { // "GIF89a" in front of a script makes no picture
		return fileTypes[textType(start)]
	}
	for _, s := range signatures {
		if bytes.HasPrefix(start, []byte(s.start)) {
			return fileTypes[s.name]
		}
	}
	for _, look := range []func([]byte) string{containerType, windowsType, imageType, archiveType, textType} {
		if name := look(start); name != "" {
			return fileTypes[name]
		}
	}
	return nil
}

func at(b []byte, offset int, text string) bool {
	return len(b) >= offset+len(text) && string(b[offset:offset+len(text)]) == text
}

// containerType: formats that are boxes for many others.
func containerType(b []byte) string {
	switch {
	case at(b, 0, "PK\x03\x04"), at(b, 0, "PK\x05\x06"), at(b, 0, "PK\x07\x08PK\x03\x04"):
		return zipType(b)
	case at(b, 0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
		// The class number of Windows installers, which stands in the directory of the file.
		if bytes.Contains(b, []byte("\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46")) {
			return "msi"
		}
		return "ole"
	case at(b, 0, "RIFF") && at(b, 8, "WEBP"):
		return "webp"
	case at(b, 0, "RIFF") && at(b, 8, "WAVE"):
		return "wav"
	case at(b, 0, "RIFF") && at(b, 8, "AVI "):
		return "avi"
	case at(b, 4, "ftyp") && len(b) >= 12:
		switch string(b[8:12]) {
		case "heic", "heix", "hevc", "heim", "heis", "mif1", "msf1", "avif", "avis":
			return "heic"
		case "qt  ":
			return "mov"
		}
		return "mp4"
	case at(b, 4, "moov"), at(b, 4, "mdat"), at(b, 4, "wide"):
		return "mov"
	}
	return ""
}

// zipType looks at the names of the first files in a ZIP container.
func zipType(b []byte) string {
	name := "zip"
	for i := 0; i+30 <= len(b); {
		next := bytes.Index(b[i:], []byte("PK\x03\x04"))
		if next < 0 || i+next+30 > len(b) {
			break
		}
		i += next
		end := min(len(b), i+30+int(binary.LittleEndian.Uint16(b[i+26:])))
		entry := string(b[i+30 : end])
		switch {
		case entry == "AndroidManifest.xml", entry == "classes.dex", entry == "base/manifest/AndroidManifest.xml":
			return "apk"
		case entry == "META-INF/MANIFEST.MF", strings.HasPrefix(entry, "WEB-INF/"):
			name = "jar" // an APK may have this as well, so look on
		case name != "zip":
		case entry == "[Content_Types].xml", entry == "_rels/.rels", hasAnyPrefix(entry, "word/", "xl/", "ppt/", "docProps/", "visio/"):
			name = "ooxml"
		case entry == "mimetype":
			name = "odf"
		}
		i += 30
	}
	return name
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}

func windowsType(b []byte) string {
	if at(b, 0, "MZ") {
		return "exe"
	}
	return ""
}

func imageType(b []byte) string {
	switch {
	case len(b) >= 18 && at(b, 0, "BM") && at(b, 6, "\x00\x00\x00\x00") && b[14] >= 12 && b[15] == 0:
		return "bmp"
	case len(b) >= 22 && (at(b, 0, "\x00\x00\x01\x00") || at(b, 0, "\x00\x00\x02\x00")) && b[4] > 0 && b[5] == 0 && b[9] == 0:
		return "ico"
	}
	return ""
}

func archiveType(b []byte) string {
	switch {
	case at(b, 0, "BZh") && (at(b, 4, "1AY&SY") || at(b, 4, "\x17\x72\x45\x38\x50\x90")):
		return "bz2"
	case at(b, 0, "\xca\xfe\xba\xbe") && len(b) >= 8:
		// Java and Apple chose the same number. Apple counts processors here, Java its versions.
		if binary.BigEndian.Uint32(b[4:]) < 40 {
			return "macho"
		}
		return "class"
	}
	return ""
}

// textType: programs and pages in plain text.
func textType(b []byte) string {
	b = bytes.TrimLeft(bytes.TrimPrefix(b, utf8BOM), " \t\r\n")
	head := strings.ToLower(string(b[:min(len(b), 4<<10)]))
	switch {
	case strings.HasPrefix(head, "#!"):
		if line, _, _ := strings.Cut(head, "\n"); strings.Contains(line, "php") {
			return "php"
		}
		if strings.HasPrefix(strings.TrimLeft(head[2:], " "), "/") {
			return "sh"
		}
		return ""
	case hasAnyPrefix(head, "<?php", "<?="):
		return "php"
	case strings.HasPrefix(head, "<%"):
		return "jsp"
	case startsBatch(b[:min(len(b), 4<<10)]):
		return "bat"
	case !strings.HasPrefix(head, "<"):
		return ""
	}
	root := pageRoot(head)
	switch {
	case strings.HasPrefix(root, "<svg"):
		return "svg"
	case hasAnyPrefix(root, "<!doctype html", "<html", "<head", "<body", "<script", "<iframe"):
		return "html"
	}
	return ""
}

// pageRoot skips the XML line, comments and the document type of an SVG.
func pageRoot(head string) string {
	for {
		end := ""
		switch {
		case strings.HasPrefix(head, "<?xml"):
			end = "?>"
		case strings.HasPrefix(head, "<!--"):
			end = "-->"
		case strings.HasPrefix(head, "<!doctype svg"):
			end = ">"
		default:
			return head
		}
		_, rest, found := strings.Cut(head, end)
		if !found {
			return ""
		}
		head = strings.TrimLeft(rest, " \t\r\n")
	}
}

// looksLikeText accepts every text without NUL that is UTF-8, whole or cut off.
func looksLikeText(b []byte) bool {
	b = b[:min(len(b), 4<<10)]
	return bytes.IndexByte(b, 0) < 0 && utf8.Valid(b[:lastWholeRune(b)])
}

// utf16Text returns the letters of a text that Windows programs write in two bytes each, or
// nil when b is none. Sound can start with the same two bytes.
func utf16Text(b []byte) []byte {
	low := 0
	switch {
	case at(b, 0, "\xff\xfe"):
	case at(b, 0, "\xfe\xff"):
		low = 1
	default:
		return nil
	}
	var text []byte
	for i := 2; i+1 < len(b); i += 2 {
		if c := b[i+low]; b[i+1-low] == 0 && c != 0 {
			text = append(text, c)
		}
	}
	if len(text) < (len(b)-2)/4 || !mostlyText(text) {
		return nil
	}
	return text
}

func lastWholeRune(b []byte) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if utf8.FullRune(b[i:]) {
				return len(b)
			}
			return i
		}
	}
	return len(b)
}
