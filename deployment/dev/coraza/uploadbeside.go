package main

// Files that come as values of a form or of JSON, and what the fields beside them say:
// {"filename": "foto.jpg", "data": "/9j/4AAQ..."}. uploadencoded.go finds the files.
//
// The names of an object are compared with its files when it ends, because the name can
// come last. It is not known which name belongs to which file, so in doubt they fit.

import (
	"regexp"
	"slices"
	"strings"
)

// fileNotes remembers what one body says about files. nil = files are not checked.
type fileNotes struct {
	rules  *uploadRules
	levels []fileLevel // the objects that are open; a form has only one
	later  bool        // the body is a later piece of a file
	inside int         // JSON inside a value of JSON, and so on
	other  *fileNotes  // of a second reading of the same body
	field  fieldKind   // of the last value

	piece  *uploadProblem // of a file that can only be a later piece; its number may come last
	judged int            // changes to the outermost level when problem was asked last
	doubt  *uploadProblem // and the answer
}

type fileLevel struct {
	item   bool // an element of a list, or a whole document
	claims []fileClaim
	files  []besideFile // no two are the same
	count  int
	parts  []content // files of a form that carry their own name
	change int       // counts what was added
	keys   []string  // names of JSON fields with one of these
	twice  bool      // one of those came again: some programs take the last, some the first
	stored bool      // it has the address of a file that is stored already
	full   bool      // there were more claims than are kept
}

type besideFile struct {
	content
	field   string // that it stood in, see plainKey
	row     string // of a form, see rowOf
	below   bool   // it stood in an object inside this one
	general bool   // the field can hold anything, as "content" does
	upload  bool   // the field is called like an uploaded file
}

// fileClaim is a name or a type that stands beside a file.
type fileClaim struct {
	ext    string
	why    string // the name is made to mislead
	field  string // that it is about: nama_foto is about "foto"; "" = it does not say
	row    string // of a form, see rowOf
	strict bool   // the field can only mean the name of a file
	exact  bool   // and it says nothing else, as cover_filename does
	below  bool   // it stood in an object inside this one
	about  bool   // it is about a picture, as image_name is
	typed  bool   // it is a type and no name
	list   bool   // one of several names, as nama_file[]
}

const mostClaims = 20

func newFileNotes(rules *uploadRules, names []bodyName, later bool) *fileNotes {
	if rules == nil {
		return nil
	}
	n := &fileNotes{rules: rules, levels: make([]fileLevel, 1, 8), later: later}
	for _, name := range names {
		if ext := lastExtension(name.text); neverText[ext] { // a name in the address may also mean the body
			n.levels[0].claim(fileClaim{ext: ext, strict: name.strict, exact: name.strict})
		}
	}
	return n
}

// apart is for a second reading of the same body, as JSON instead of a form. Each has its
// own objects.
func (n *fileNotes) apart() *fileNotes {
	n.other = &fileNotes{rules: n.rules, later: n.later, levels: make([]fileLevel, 1, 8)}
	n.other.levels[0].claims = slices.Clone(n.levels[0].claims)
	return n.other
}

func (n *fileNotes) here() *fileLevel { return &n.levels[len(n.levels)-1] }

func (n *fileNotes) open(item bool) {
	if n != nil {
		n.levels = append(n.levels, fileLevel{item: item})
	}
}

// close: files without a name belong to the object around this one, and so do names
// without a file, but not those of an element of a list.
func (n *fileNotes) close(b *fieldBatch) {
	if n == nil || len(n.levels) < 2 {
		return
	}
	last := n.levels[len(n.levels)-1]
	n.levels = n.levels[:len(n.levels)-1]
	outer := n.here()
	switch {
	case len(last.files) > 0 && len(last.claims) > 0:
		b.refuse(n.rules.beside(last, n.later))
	case len(last.files) > 0:
		for _, f := range last.files {
			f.below = true
			outer.file(f)
		}
		outer.count += last.count - len(last.files)
	case !last.item:
		for _, c := range last.claims {
			if last.stored && !c.strict {
				continue // {"cover": {"name": "a.jpg", "url": "/a.jpg"}, "file": another one}
			}
			c.below = true
			outer.claim(c)
		}
	}
}

// end is the end of the body.
func (n *fileNotes) end(b *fieldBatch) {
	if n == nil {
		return
	}
	for len(n.levels) > 1 {
		n.close(b)
	}
	b.refuse(n.rules.beside(n.levels[0], n.later))
	if !n.later && (n.other == nil || !n.other.later) {
		b.refuse(n.piece)
	}
	n.levels[0], n.piece = fileLevel{}, nil
	n.other.end(b)
}

// problem is what would be refused if the body ended here.
func (n *fileNotes) problem() *uploadProblem {
	if n == nil {
		return nil
	}
	change := n.levels[0].change + 1
	if n.later {
		change = -change
	}
	if n.judged != change {
		n.judged, n.doubt = change, n.rules.beside(n.levels[0], n.later)
	}
	if n.doubt != nil {
		return n.doubt
	}
	return n.other.problem()
}

// contradicts: until this is settled the rest has to wait, because the part that counts may
// be complete already.
func (n *fileNotes) contradicts() bool { return n != nil && n.rules.block && n.problem() != nil }

// unlessPiece refuses a file at the end of the body, if no field says that it is a later
// piece. Only the last byte waits for that: such pieces are often larger than what is held.
func (n *fileNotes) unlessPiece(no *uploadProblem) {
	if n.piece == nil {
		n.piece = no
	}
}

func (b *fieldBatch) refuse(no *uploadProblem) {
	if b.upload == nil {
		b.upload = no
	}
}

func (l *fileLevel) claim(c fileClaim) {
	if l.full { // from here on only the formats differ, as with the files
		c.field, c.row = "", ""
	}
	loose := -1
	for i, have := range l.claims {
		if have == c {
			return
		}
		if !have.strict {
			loose = i
		}
	}
	// Copies, because these can be a few letters of a long text.
	c.ext, c.field, c.row = strings.Clone(c.ext), strings.Clone(c.field), strings.Clone(c.row)
	if len(l.claims) < mostClaims {
		l.claims = append(l.claims, c)
		l.change++
		return
	}
	if !l.full {
		all := append(l.claims, c)
		l.full, l.claims = true, nil
		l.change++
		for _, c := range all {
			l.claim(c)
		}
		return
	}
	if c.strict && loose >= 0 {
		l.claims[loose] = c
		l.change++
	}
}

func (l *fileLevel) file(f besideFile) {
	if l.count++; l.count == 2 {
		l.change++ // beside asks whether there is only one
	}
	if len(l.files) >= mostClaims { // from here on only the formats differ, and there are few
		f.field, f.row, f.upload = "", "", false
	}
	if !slices.Contains(l.files, f) {
		f.field, f.row = strings.Clone(f.field), strings.Clone(f.row)
		l.files = append(l.files, f)
		l.change++
	}
}

// part notes a file of a form that is judged by itself, for the values beside it.
func (n *fileNotes) part(c content) {
	if n != nil && c.real != nil && !slices.Contains(n.levels[0].parts, c) {
		n.levels[0].parts = append(n.levels[0].parts, c)
		n.levels[0].change++
	}
}

// beside judges the files of one object by the names in it. A harmless file under another
// name is no lie: {"name": "setup.exe", "icon": a picture}.
func (u *uploadRules) beside(l fileLevel, later bool) *uploadProblem {
	risky, direct := false, false
	for _, f := range l.files {
		risky = risky || !f.harmless()
		direct = direct || !f.below
	}
	if len(l.files) == 0 {
		return nil
	}
	var claims []fileClaim
	for _, claim := range l.claims {
		if claim.below && !claim.strict && !direct {
			continue // {"foto": {"name": "a.jpg", "url": ...}, "import": {"data": a table}}
		}
		if claim.strict = claim.strict && !claim.below; !claim.strict && !risky {
			continue
		}
		claims = append(claims, claim)
		switch {
		case claim.why != "":
			return &uploadProblem{uploadRulePrefix + "name", claim.why}
		case u.allow[claim.ext], claim.ext == "com" && !risky: // a title such as "Kontrak toko.com"
		case hiddenPrograms[claim.ext], claim.strict && programExtensions[claim.ext]:
			return &uploadProblem{uploadRulePrefix + "executable", "extension of a program (." + claim.ext + ")"}
		case u.allow != nil && claim.strict && !u.allowsExtension(claim.ext) && (risky || kindOfExtension(claim.ext) != kindImage):
			return &uploadProblem{uploadRulePrefix + "not_allowed", "extension ." + shownExtension(claim.ext)}
		}
	}
	for _, f := range l.files {
		if f.harmless() {
			continue
		}
		var mine []fileClaim
		var exts []string
		for _, claim := range claims {
			if l.concerns(claim, f) {
				mine, exts = append(mine, claim), append(exts, claim.ext)
			}
		}
		if len(mine) == 0 {
			if f.script && u.allow != nil {
				return &uploadProblem{uploadRulePrefix + "not_allowed", "file without extension"}
			}
			continue
		}
		if no := u.encoded(f.content, "", false); no != nil {
			return no
		}
		if later && f.middle(exts) || f.explained() && l.taken(f.content, mine) {
			continue
		}
		fitting := 0
		for _, claim := range mine {
			switch {
			case f.fits(claim.ext), claim.about && f.general && f.text && !f.script: // {"image_name": ..., "content": the article}
				fitting++
			case claim.strict && (l.twice || l.count == 1 && !l.full && !f.hasBetter(claim, mine)):
				return wrongContent(f.content, claim.ext)
			}
		}
		if fitting == 0 {
			return wrongContent(f.content, mine[0].ext)
		}
	}
	return nil
}

// concerns: the claim may be about this file. It is not when it stands in another row of a
// form, or when it is about another field, whose file it fits:
// {"nama_foto": "a.jpg", "foto": a photo, "berkas": a zip file}.
func (l *fileLevel) concerns(claim fileClaim, f besideFile) bool {
	if !l.full && !sameRow(claim.row, f.row) {
		return false
	}
	if !f.upload || f.script || l.twice || claim.isAbout(f) {
		return true
	}
	for _, other := range l.files {
		if claim.isAbout(other) && !other.empty && other.fits(claim.ext) {
			return false
		}
	}
	return true
}

// usualFields hold the file that a name without another word is about.
var usualFields = wordSet("file berkas")

func (c fileClaim) isAbout(f besideFile) bool {
	return c.field != "" && c.field == f.field || c.field == "" && (f.field == "" || usualFields[f.field])
}

// hasBetter: another name fits, and says more about this file than claim does.
func (f besideFile) hasBetter(claim fileClaim, claims []fileClaim) bool {
	for _, other := range claims {
		if f.fits(other.ext) && (other.exact && !claim.exact || other.row == f.row && claim.row != f.row || !other.typed && (claim.list || claim.about && !claim.isAbout(f))) {
			return true
		}
	}
	return false
}

// explained: beside the real file this may be a signature, a fingerprint or an article.
func (c content) explained() bool {
	return c.real == nil && (!c.text || !c.script && (c.markup || c.armor))
}

// taken: another file that we know has every name, so that c may be something about it.
func (l *fileLevel) taken(c content, claims []fileClaim) bool {
	for _, claim := range claims {
		found := false
		for _, other := range l.files {
			found = found || other.content != c && other.real != nil && other.fits(claim.ext)
		}
		for _, part := range l.parts {
			found = found || part.fits(claim.ext)
		}
		if !found {
			return false
		}
	}
	return true
}

// ---- Names of fields ---------------------------------------------------------------------

// plainKey returns the last part of a name in small letters and digits: json.files.#.fileName
// and files[0][file_name] are both "filename".
func plainKey(name string) string {
	name = strings.TrimRight(name, "]")
	for {
		cut := strings.LastIndexAny(name, ".[$")
		if cut < 0 || strings.Trim(name[cut+1:], "#0123456789]") != "" {
			name = name[cut+1:]
			break
		}
		name = strings.TrimRight(name[:cut], "]")
	}
	return strings.Map(func(c rune) rune {
		switch {
		case c >= 'A' && c <= 'Z':
			return c + 'a' - 'A'
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			return c
		}
		return -1
	}, name)
}

func hasWord(key string, words []string) bool {
	for _, word := range words {
		if strings.Contains(key, word) {
			return true
		}
	}
	return false
}

var (
	exactNames  = wordSet("filename namafile")
	strictNames = []string{"filename", "namafile", "originalname"}
	// These are titles as often as names of files.
	captions   = []string{"namaberkas", "namagambar", "namafoto", "imagename"}
	looseNames = wordSet("name nama file fname berkas path filepath title judul key")
	// A key with one word of each list, such as nama_lampiran or photoName.
	wordsForName    = []string{"name", "nama", "nm"}
	wordsForPicture = []string{"foto", "photo", "image", "img", "pic", "gambar", "avatar", "logo", "cover", "thumb"}
	wordsForFile    = append([]string{"file", "berkas", "attachment", "lampiran", "dokumen", "document", "doc", "scan", "surat", "bukti",
		"ktp", "ijazah", "upload", "asli"}, wordsForPicture...)

	// What is left of such a key is the field that the name or the type is about.
	wordsOfClaims = []string{"filename", "namafile", "nmfile", "originalname", "original", "asli", "mimetype", "contenttype", "mediatype",
		"name", "nama", "nm", "extension", "ekstensi", "format", "jenis", "type", "tipe", "mime", "ext"}

	exactTypes   = wordSet("type format ext extension ekstensi jenis tipe")
	wordsForType = []string{"type", "tipe", "jenis", "format", "ext", "ekstensi"}

	// Fields that hold a file and hardly anything else.
	wordsForContent = append([]string{"base64", "b64", "blob", "selfie", "video", "audio"}, wordsForFile...)
	// These hold anything, also a file.
	generalWords  = []string{"data", "content", "payload", "binary", "bytes", "body", "konten", "resume", "media"}
	exactGeneral  = wordSet("data content contents contentbytes binary bytes body konten isi media kk ttd cv")
	noFiles       = []string{"meta", "subtitle", "caption", "transcript", "lyric"}
	endsOfNoFiles = []string{"id", "hash", "hashes", "token", "tokens", "key", "state", "signature", "checksum", "embedding", "embeddings",
		"vector", "vectors", "descriptor", "descriptors", "features", "template", "templates"}
)

// fieldKind is what the name of a field says about its value.
type fieldKind struct {
	kind   string // the whole name, see fieldBatch.add
	key    string
	strict bool   // the name of a file and nothing else
	exact  bool   // and of no special one, as cover_filename
	loose  bool   // it can be the name of a file
	about  bool   // the name of a picture
	title  bool   // as often a title
	head   bool   // judul or title: most often a title
	typed  bool   // the type of a file
	piece  bool   // the number of a piece
	holds  bool   // the value can be a file
	opaque bool   // and is one, even when nobody knows its format
	upload bool   // the value is an uploaded file, and no state or record
	state  bool   // the value is a state, a hash or a text about a file
	url    bool   // the value is an address
	of     string // the field that such a name is about
	row    string // see rowOf
}

// about looks at a name. Values with the same one follow each other in long lists.
func (n *fileNotes) about(kind string) *fieldKind {
	if n.field.kind != kind || kind == "" {
		n.field = kindOfField(kind)
	}
	return &n.field
}

func kindOfField(kind string) fieldKind {
	f := fieldKind{kind: kind, key: plainKey(kind[max(0, len(kind)-longestName):])}
	if strings.ContainsAny(kind, "\"{") {
		return f // the beginning of a JSON text that was read as a form
	}
	key := f.key
	f.title = hasWord(key, captions)
	f.strict, f.loose = namesFile(key)
	f.exact = exactNames[key]
	f.about = !f.exact && (f.strict || f.loose || f.title) && hasWord(key, wordsForPicture)
	f.head = key == "judul" || key == "title"
	f.of, f.row = fieldOfClaim(key), rowOf(kind)
	f.url = strings.HasSuffix(key, "url") || strings.HasSuffix(key, "src") || strings.HasSuffix(key, "href")
	f.typed = exactTypes[key] || strings.Contains(key, "mime") ||
		hasWord(key, wordsForType) && (strings.Contains(key, "content") || strings.Contains(key, "media") || hasWord(key, wordsForFile))
	_, f.piece = pieceKeys[key]
	f.upload = hasWord(key, []string{"file", "berkas", "attachment", "lampiran", "dokumen", "document", "upload", "base64"})
	f.state = hasWord(key, noFiles) || slices.ContainsFunc(endsOfNoFiles, func(end string) bool { return strings.HasSuffix(key, end) })
	if f.state {
		return f
	}
	f.opaque = exactGeneral[key] || hasWord(key, wordsForContent)
	f.holds = f.opaque || hasWord(key, generalWords)
	return f
}

// namesFile: strict = the field can only be the name of a file.
func namesFile(key string) (strict, loose bool) {
	if hasWord(key, strictNames) {
		return true, false
	}
	return false, looseNames[key] || hasWord(key, wordsForName) && hasWord(key, wordsForFile)
}

// fieldOfClaim: nama_foto is about foto, image_type about image, and filename about none.
func fieldOfClaim(key string) string {
	left := key
	for _, word := range wordsOfClaims {
		left = strings.Replace(left, word, "", 1)
	}
	if left == key {
		return "" // judul, path
	}
	return fieldOfFile(left)
}

// fieldOfFile: foto_base64 and photoData are the fields foto and photo, and data is none.
func fieldOfFile(key string) string {
	for _, word := range []string{"base64", "b64", "blob", "content", "data"} {
		key = strings.Replace(key, word, "", 1)
	}
	return key
}

var numbersInName = regexp.MustCompile(`\[[0-9]+\]`)

// rowOf returns the name up to its last number: f[1] of f[1][name]. When nothing follows,
// only the numbers: [1] of name[1]. In JSON each row is an object.
func rowOf(name string) string {
	if len(name) > longestName {
		return ""
	}
	all := numbersInName.FindAllStringIndex(name, -1)
	if len(all) == 0 {
		return ""
	}
	if end := all[len(all)-1][1]; end < len(name) {
		return name[:end]
	}
	return numbersOf(name)
}

func numbersOf(name string) string {
	return strings.Join(numbersInName.FindAllString(name, -1), "")
}

// sameRow: f[1][name] belongs to f[1][data] and to f[1][data][0], and name[1] to data[1] and
// to data[1][base64]. A name without a number can belong to every row.
func sameRow(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	if a[0] == '[' || b[0] == '[' {
		a, b = numbersOf(a), numbersOf(b)
	}
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

const longestClaim = 4 << 10

// claimOf reads a value that says what a file beside it should be.
func (f *fieldKind) claimOf(value string) (fileClaim, bool) {
	claim, ok := f.claim(value)
	claim.field, claim.row, claim.list = f.of, f.row, strings.Contains(f.kind, "[]")
	return claim, ok
}

func (f *fieldKind) claim(value string) (fileClaim, bool) {
	if len(value) <= longestName && f.typed {
		word, _, _ := strings.Cut(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(value), ".")), ";")
		if word = strings.TrimSpace(word); neverText[word] {
			return fileClaim{ext: word, typed: true}, true
		}
		ext := claimOfType(word)
		return fileClaim{ext: ext, typed: true}, ext != ""
	}
	if f.strict && len(value) <= longestClaim {
		claim := fileClaim{ext: lastExtension(value[max(0, len(value)-longestName):]), why: badName(value), strict: true, exact: f.exact, about: f.about}
		if endsWithDegree(value, claim.ext) {
			return fileClaim{}, false
		}
		return claim, claim.ext != "" || claim.why != ""
	}
	if !f.loose || len(value) > longestName || strings.Contains(value, "://") {
		return fileClaim{}, false
	}
	ext := lastExtension(value)
	switch {
	case f.head && hiddenPrograms[ext] && strings.Contains(strings.TrimSpace(value), " "):
		return fileClaim{}, false // "Membuat login.php"
	case usualExtension(value):
		return fileClaim{ext: ext, why: badName(value), strict: f.title, about: f.about}, true
	case len(ext) == 3 && !knownExtensions[ext] && !programExtensions[ext] && strings.Trim(ext, "0123456789") != "":
		return fileClaim{ext: ext}, true // jadwal.ics: a file of another kind has its own name
	}
	return fileClaim{}, false
}

// endsWithDegree: somebody typed "Ijazah Siti Aminah, S.Pd." or "PT Maju Tbk." as the name.
func endsWithDegree(value, ext string) bool {
	bare := strings.TrimRight(value, ". ")
	return len(bare) < len(strings.TrimRight(value, " ")) && !knownExtensions[ext] && !programExtensions[ext] && badName(bare) == ""
}

// lastExtension returns "" when the name has none, or nothing that could be one.
func lastExtension(name string) string {
	if strings.IndexByte(name, '.') < 0 {
		return ""
	}
	exts := splitFileName(name)
	if len(exts) == 0 {
		return ""
	}
	ext := exts[len(exts)-1]
	if len(ext) == 0 || len(ext) > 10 || strings.Trim(ext, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
		return ""
	}
	return ext
}

// usualExtension: "toko.com" is no name of a file, "foto.jpg" and "a.exe" are.
func usualExtension(name string) bool {
	ext := lastExtension(name)
	return knownExtensions[ext] && !programExtensions[ext] || hiddenPrograms[ext]
}

// ---- Pieces ------------------------------------------------------------------------------

// pieceKeys are fields that number the pieces of a file, or say where one starts, with the
// value of the first one. What is known for sure is refused in a later piece as well.
var pieceKeys = map[string]int64{"chunk": 0, "chunkindex": 0, "dzchunkindex": 0, "chunknumber": 0, "chunkno": 0, "currentchunk": 0,
	"currentchunkindex": 0, "chunknum": 0, "chunkid": 0, "chunkoffset": 0, "chunkstart": 0, "startbyte": 0, "byteoffset": 0,
	"startoffset": 0, "segmentindex": 0, "blockindex": 0, "sliceindex": 0, "pieceindex": 0,
	"flowchunknumber": 1, "resumablechunknumber": 1, "partnumber": 1, "partno": 1, "part": 0, "partindex": 0, "qqpartindex": 0,
	"index": 0, "sequence": 0, "offset": 0, "position": 0, "start": 0}

func numbersLaterPiece(key, value string) bool {
	first, found := pieceKeys[key]
	return found && len(value) <= 19 && (isAbove(value, first) || value == "-1") // -1 is the last one for some
}

// number takes a value of JSON without quotes.
func (n *fileNotes) number(kind, value string) {
	if n != nil && !n.later {
		if f := n.about(kind); f.piece && numbersLaterPiece(f.key, value) {
			n.later = true
		}
	}
}
