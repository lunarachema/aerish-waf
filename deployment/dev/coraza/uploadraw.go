package main

// upload_check for a body that is one file, without a form around it.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// rawPeek is what every body is looked at. Only a body that may be a file is held back
// further, because a stream of small messages has to go on.
const rawPeek = 512

// checkRawUpload looks at a body that is one file. The body stays complete.
func checkRawUpload(u *uploadRules, r *http.Request) *uploadProblem {
	if u == nil || r.Body == nil || r.Body == http.NoBody || r.Method != http.MethodPut && r.Method != http.MethodPost && r.Method != http.MethodPatch {
		return nil
	}
	media, params := mediaType(r.Header.Get("Content-Type"))
	start, err := io.ReadAll(io.LimitReader(r.Body, rawPeek))
	var names []string
	for _, name := range rawNames(r) {
		if name.strict || !strings.HasPrefix(media, "text/") { // ?file=foto.jpg and a comment about it
			names = append(names, name.text)
		}
	}
	body := rawBody{media: media, boundary: params["boundary"], coding: contentCoding(r), named: len(names) > 0}
	if err == nil && len(start) == rawPeek && body.mayBeFile(start) {
		var more []byte
		more, err = io.ReadAll(io.LimitReader(r.Body, fileStart-rawPeek))
		start = append(start, more...)
	}
	rest := io.Reader(r.Body)
	if err != nil {
		rest = failedRead{err}
	}
	r.Body = &prefixedBody{Reader: io.MultiReader(bytes.NewReader(start), rest), Closer: r.Body}
	if !body.mayBeFile(start) {
		return nil
	}
	start, readable := unpacked(body.coding, start)
	if !readable && fileTypeOf(start) == nil {
		return nil // packed in a way that we cannot read
	}
	if m := signedChunk.FindIndex(start[:min(len(start), 200)]); m != nil {
		start = start[m[1]:]
	}
	names = slices.DeleteFunc(names, func(name string) bool { return notItsName(r, name, start) })
	return u.checkPiece(names, r.Header.Get("Content-Type"), start, isLaterPiece(r))
}

// signedChunk stands before each piece of a body that an S3 program signs piece by piece.
var signedChunk = regexp.MustCompile(`^[0-9a-f]+;chunk-signature=[0-9a-f]{64}\r\n`)

// notItsName: the address of a PUT request is not always the name of the file.
func notItsName(r *http.Request, name string, start []byte) bool {
	if r.Method != http.MethodPut || name != lastOfPath(r) {
		return false
	}
	if at(start, 0, "\x00\x05\x16\x07") { // macOS writes such a file beside each picture
		return strings.HasPrefix(name, "._")
	}
	if strings.HasPrefix(name, "~$") && len(start) <= 200 {
		return true // Office writes such a file beside each open document
	}
	// PUT /upload.php is a program that takes something, unless code for it arrives.
	c := contentOf(start)
	return serverPrograms[lastExtension(name)] && !c.script && (c.real == nil || c.real.kind != kindProgram) &&
		!hasServerScript(start, c.real != nil && c.real.kind == kindImage, true)
}

var serverPrograms = wordSet("php php3 php4 php5 php7 php8 phtml asp aspx ashx asmx jsp jspx cfm cgi")

// rawBody is what the headers say about a body.
type rawBody struct {
	media, boundary, coding string
	named                   bool
}

// mayBeFile decides whether a body is judged as a file.
func (r rawBody) mayBeFile(start []byte) bool {
	start, _ = unpacked(r.coding, start)
	switch {
	case len(start) == 0:
		return false
	case strings.HasPrefix(r.media, "multipart/"):
		// Its parts are judged one by one, unless nobody finds a part at the start.
		return r.named && !bytes.HasPrefix(bytes.TrimLeft(start, "\r\n"), []byte("--"+r.boundary))
	case isFileMedia(r.media), r.named && !hasFields(r.media, start):
		return true
	case looksLikeText(start):
		return false // the reader of its fields looks for files in it
	}
	// A type that says nothing about files, for example text/plain, around a known format.
	// Records are packed as well.
	if t := fileTypeOf(start); t != nil {
		return t.name != "gz" && surely(t, start)
	}
	// The start of a disk image: empty, or the start record of a disk.
	return len(start) >= rawPeek && (len(bytes.Trim(start[:rawPeek], "\x00")) == 0 || at(start, rawPeek-2, "\x55\xaa"))
}

// hasFields: the body is made of names and values. The announced type has to agree.
func hasFields(media string, start []byte) bool {
	start = start[:min(len(start), rawPeek)]
	switch kindOfBody(media, start) {
	case bodyForm:
		return !bytes.ContainsAny(start, " \t\r\n") || formStart.Match(start) || startsJSON.Match(start)
	case bodyXML:
		return bytes.HasPrefix(bytes.TrimLeft(bytes.TrimPrefix(start, utf8BOM), " \t\r\n"), []byte("<"))
	case bodyJSON:
		return startsJSON.Match(start) || strings.Contains(media, "json") && jsonWord.Match(start)
	}
	return false
}

var (
	// startsJSON: a script may start with a bracket as well.
	startsJSON = regexp.MustCompile(`^(?:\xef\xbb\xbf)?\s*(?:\{\s*["}]|\[\s*[\[{"\]\d-])`)
	jsonWord   = regexp.MustCompile(`^\s*(?:"[^"\r\n]*"?|true|false|null|-?\d[\d.eE+-]*)\s*$`)
	formStart  = regexp.MustCompile(`^[\w.\[\]%+-]{1,200}=`)
)

func isFileMedia(media string) bool {
	return hasAnyPrefix(media, "image/", "audio/", "video/", "font/") || rawFileTypes[media]
}

var rawFileTypes = map[string]bool{
	"application/octet-stream": true, "binary/octet-stream": true, "application/offset+octet-stream": true,
	"application/pdf": true, "application/zip": true, "application/x-zip-compressed": true,
	"application/gzip": true, "application/x-gzip": true, "application/x-tar": true, "application/x-rar-compressed": true,
	"application/vnd.rar": true, "application/x-7z-compressed": true, "application/msword": true, "application/vnd.ms-excel": true,
	"application/x-msdownload": true, "application/x-iso9660-image": true, "application/java-archive": true,
	"application/vnd.android.package-archive": true, "application/x-sh": true, "application/x-php": true, "application/wasm": true,
	"application/x-bat": true, "application/x-msdos-program": true,
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   true,
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         true,
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": true,
}

// ---- Names -------------------------------------------------------------------------------

// bodyName is a name that the request gives to its body.
type bodyName struct {
	text   string
	strict bool // it can only be the name of a file
}

// rawNames are the places where programs write the name of such a file.
func rawNames(r *http.Request) []bodyName {
	var names []bodyName
	known := map[string]bool{"": true}
	add := func(name string, strict bool) {
		if len(name) <= longestClaim && !known[name] {
			known[name] = true
			names = append(names, bodyName{name, strict})
		}
	}
	given, _ := fileNames(r.Header.Get("Content-Disposition"))
	for _, name := range otherReadings(given) {
		add(name, true)
	}
	for _, header := range []string{"X-File-Name", "X-Filename", "File-Name", "Upload-Name"} {
		for _, name := range otherReadings([]string{r.Header.Get(header)}) {
			add(name, true)
		}
	}
	if r.URL.RawQuery != "" {
		for key, values := range r.URL.Query() {
			for _, value := range values {
				if strict, loose := namesFile(plainKey(key)); strict || loose && usualExtension(value) {
					add(value, strict)
				}
			}
		}
	}
	if name := lastOfPath(r); r.Method == http.MethodPut && usualExtension(name) && !aboutTheFile(r) {
		add(name, true) // with POST the address is a program
	}
	return names
}

// aboutTheFile: the body is a list of blocks, a tag or a permission, and not the file.
func aboutTheFile(r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return false
	}
	q := r.URL.Query()
	return q.Has("tagging") || q.Has("acl") || contains([]string{"blocklist", "tags", "acl", "metadata"}, q.Get("comp"))
}

func lastOfPath(r *http.Request) string { return r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:] }

// ---- Pieces and encodings ----------------------------------------------------------------

// isLaterPiece: large files are sent in pieces, and only the first one starts like a file.
func isLaterPiece(r *http.Request) bool {
	from, _, _ := strings.Cut(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Range"))), "bytes "), "-")
	azure, _, _ := strings.Cut(strings.TrimPrefix(strings.ToLower(r.Header.Get("X-Ms-Range")), "bytes="), "-")
	if isAbove(from, 0) || isAbove(azure, 0) || isAbove(r.Header.Get("Upload-Offset"), 0) || isAbove(r.Header.Get("X-Goog-Upload-Offset"), 0) {
		return true
	}
	for name, values := range r.Header { // X-Chunk-Index
		if key, own := strings.CutPrefix(name, "X-"); own && numbersLaterPiece(plainKey(key), values[0]) {
			return true
		}
	}
	if r.URL.RawQuery == "" {
		return false
	}
	q, _ := url.ParseQuery(r.URL.RawQuery)
	for key, values := range q {
		if numbersLaterPiece(plainKey(key), values[0]) {
			return true
		}
	}
	return q.Get("comp") == "appendblock" || q.Get("comp") == "block" && q.Get("blockid") != ""
}

func isAbove(number string, least int64) bool {
	n, err := strconv.ParseInt(strings.TrimSpace(number), 10, 64)
	return err == nil && n > least
}

func contentCoding(r *http.Request) string {
	coding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if coding == "identity" {
		return ""
	}
	return coding
}

// unpacked returns the start of a packed body. Bytes that are not packed as they say stay
// as they are; ok is false when nobody here can read the packing.
func unpacked(coding string, start []byte) (plain []byte, ok bool) {
	var in io.Reader
	var err error
	switch coding {
	case "":
		return start, true
	case "gzip", "x-gzip":
		in, err = gzip.NewReader(bytes.NewReader(start))
	case "deflate":
		in, err = zlib.NewReader(bytes.NewReader(start))
	default:
		return start, false
	}
	if err != nil {
		return start, true
	}
	plain, _ = io.ReadAll(io.LimitReader(in, fileStart)) // cut off, so there is an error
	return plain, true
}

type failedRead struct{ err error }

func (f failedRead) Read([]byte) (int, error) { return 0, f.err }
