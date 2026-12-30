package main

// Personal data in answers: what is looked for and how it is masked. How an answer is held
// back while it is looked at is in response_inspect.go.
//
// A number is reported only when it is built like the real thing, because order numbers
// and time stamps of the same length are far more common. Demonstration numbers such as
// 1234567890123456 are therefore not found.
//
// Not found: data in pictures, PDF and Office files, UTF-16 text, and values written with
// escapes inside (budi%40example.com).

import (
	"bytes"
	"regexp"
	"sort"
	"strings"
)

type dlpCfg struct {
	Enabled   bool         `json:"enabled"`
	Mode      string       `json:"mode"`   // block | monitor | redact (also "mask")
	MaxKB     int          `json:"max_kb"` // how much of an answer is checked, default 1024
	Detectors dlpDetectors `json:"detectors"`
}

type dlpDetectors struct {
	CreditCard bool                `json:"credit_card"`
	NIK        bool                `json:"nik"`
	Email      bool                `json:"email"`
	PhoneID    bool                `json:"phone_id"`
	Custom     []dlpCustomDetector `json:"custom"`
}

type dlpCustomDetector struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	CI      bool   `json:"ci"` // upper and lower case are the same
}

const (
	dlpDefaultKB  = 1024
	dlpMostKB     = 10240 // held in memory per request in block mode
	dlpMostCustom = 20
	dlpMostLength = 1000 // of an own pattern
)

type dlpRules struct {
	mode                    string // monitor | block | redact
	limit                   int    // bytes
	nik, card, phone, email bool
	custom                  []dlpPattern
	leavesPacking           bool // compress.go packs, by its own rules about pages
}

type dlpPattern struct {
	kind string
	re   *regexp.Regexp
}

// compileDLP returns nil when nothing has to be looked at. engine is the inspection mode
// of the site: a site that only watches is not blocked by this either, and a site whose
// protection is off gets only the masking, which has always been independent of it.
func compileDLP(cfg dlpCfg, engine string, report reportFunc) *dlpRules {
	if !cfg.Enabled {
		return nil
	}
	d := cfg.Detectors
	c := &dlpRules{mode: "monitor", limit: dlpDefaultKB << 10, nik: d.NIK, card: d.CreditCard, phone: d.PhoneID, email: d.Email}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "block":
		c.mode = "block"
		if d.Email {
			report("dlp.detectors.email", "Every page that shows an e-mail address will be blocked, also the site's own contact address.")
		}
	case "redact", "mask":
		c.mode = "redact"
	}
	if c.mode != "redact" && strings.EqualFold(engine, "Off") {
		report("dlp.mode", "The protection of this site is off, so answers are not checked.")
		return nil
	}
	if c.mode == "block" && strings.EqualFold(engine, "DetectionOnly") {
		c.mode = "monitor"
	}
	if cfg.MaxKB > 0 {
		c.limit = min(cfg.MaxKB, dlpMostKB) << 10
	}
	c.custom = compileDLPPatterns(d.Custom, report)
	if !c.nik && !c.card && !c.phone && !c.email && len(c.custom) == 0 {
		return nil
	}
	return c
}

func compileDLPPatterns(list []dlpCustomDetector, report reportFunc) []dlpPattern {
	var out []dlpPattern
	for i, own := range list {
		expr := strings.TrimSpace(own.Pattern)
		if expr == "" {
			continue
		}
		if len(out) == dlpMostCustom || len(expr) > dlpMostLength {
			report.at("dlp.detectors.custom", i, "pattern")("Too many patterns or a pattern that is too long. This one is not used.")
			continue
		}
		if own.CI {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			report.at("dlp.detectors.custom", i, "pattern")("The pattern does not work: " + err.Error() + ". It is not used.")
			continue
		}
		if re.MatchString("") {
			report.at("dlp.detectors.custom", i, "pattern")("The pattern matches everything. It is not used.")
			continue
		}
		name := strings.Map(func(r rune) rune {
			if r < 0x20 || r == ';' {
				return -1
			}
			return r
		}, strings.TrimSpace(own.Name))
		if name == "" {
			name = "custom"
		}
		if runes := []rune(name); len(runes) > 40 {
			name = string(runes[:40])
		}
		out = append(out, dlpPattern{kind: "custom:" + name, re: re})
	}
	return out
}

// dlpHit is a place in a text that holds personal data.
type dlpHit struct {
	kind       string
	start, end int
}

// find returns the hits in order and without overlap.
func (c *dlpRules) find(text []byte) []dlpHit {
	var hits []dlpHit
	if c.nik || c.card || c.phone {
		hits = c.findNumbers(text, hits)
	}
	if c.email {
		hits = findEmails(text, hits)
	}
	for _, p := range c.custom {
		for _, at := range p.re.FindAllIndex(text, -1) {
			if at[1] > at[0] {
				hits = append(hits, dlpHit{p.kind, at[0], at[1]})
			}
		}
	}
	if len(hits) < 2 {
		return hits
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].start < hits[j].start })
	out := hits[:1]
	for _, h := range hits[1:] {
		if h.start >= out[len(out)-1].end {
			out = append(out, h)
		}
	}
	return out
}

// ---- Numbers ------------------------------------------------------------------------

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isLetter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// startsWord reports whether something can begin at i: not in the middle of a word, a
// longer number, a decimal fraction or a UUID.
func startsWord(text []byte, i int) bool {
	if i == 0 {
		return true
	}
	b := text[i-1]
	switch {
	case b == '-' || b == '.':
		return i == 1 || !isDigit(text[i-2]) && !isLetter(text[i-2])
	case !isDigit(b) && !isLetter(b) && b != '_':
		return true
	}
	return escapeBefore(text, i)
}

// escapeBefore: in JSON and scripts "\n" or "\u003e" may stand before the value.
func escapeBefore(text []byte, i int) bool {
	if i >= 2 && text[i-2] == '\\' && bytes.IndexByte([]byte("nrtbf"), text[i-1]) >= 0 {
		return true
	}
	if i < 6 || text[i-6] != '\\' || text[i-5] != 'u' {
		return false
	}
	for _, b := range text[i-4 : i] {
		if !isDigit(b) && (b|0x20 < 'a' || b|0x20 > 'f') {
			return false
		}
	}
	return true
}

func endsWord(text []byte, i int) bool {
	if i == len(text) {
		return true
	}
	b := text[i]
	if b == '.' && i+1 < len(text) {
		return !isDigit(text[i+1])
	}
	return !isDigit(b) && !isLetter(b) && b != '_'
}

// digitGroups is a number with the same single separator between its groups, for example
// 4111 1111 1111 1111.
type digitGroups struct {
	buf   [20]byte
	n     int // digits in buf
	count int // groups
	sizes [5]int
	ends  [5]int // position in the text after each group
}

func (g *digitGroups) read(text []byte, i int) {
	g.n, g.count = 0, 0
	var separator byte
	for {
		from := i
		for i < len(text) && isDigit(text[i]) {
			if g.n < len(g.buf) {
				g.buf[g.n] = text[i]
				g.n++
			}
			i++
		}
		g.sizes[g.count], g.ends[g.count] = i-from, i
		g.count++
		if g.count == len(g.sizes) || g.n == len(g.buf) || i+1 >= len(text) || !isDigit(text[i+1]) {
			return
		}
		switch b := text[i]; {
		case b != ' ' && b != '-' && b != '.', separator != 0 && b != separator:
			return
		default:
			separator = b
		}
		i++
	}
}

func (c *dlpRules) findNumbers(text []byte, hits []dlpHit) []dlpHit {
	var g digitGroups
	for i := 0; i < len(text); i++ {
		if !isDigit(text[i]) {
			continue
		}
		if !startsWord(text, i) {
			for i < len(text) && isDigit(text[i]) {
				i++
			}
			continue
		}
		// Nearly all numbers in a page are short; leave them at once.
		end := i
		for end < len(text) && isDigit(text[end]) {
			end++
		}
		if end-i < 2 || end-i > 16 {
			i = end
			continue
		}
		g.read(text, i)
		if kind, stop := c.numberKind(text, &g); kind != "" {
			if kind == "phone_id" && i > 0 && text[i-1] == '+' {
				i--
			}
			hits = append(hits, dlpHit{kind, i, stop})
			end = stop
		}
		i = end
	}
	return hits
}

// numberKind looks at the first group alone, then at the groups together.
func (c *dlpRules) numberKind(text []byte, g *digitGroups) (kind string, end int) {
	n := 0
	for k := range g.count {
		if n += g.sizes[k]; n > g.n {
			break
		}
		digits, stop := g.buf[:n], g.ends[k]
		if !endsWord(text, stop) {
			continue
		}
		whole := k == 0
		switch {
		case c.nik && n == 16 && (whole || sameSizes(g.sizes[:k+1], 4, 4, 4, 4) || sameSizes(g.sizes[:k+1], 6, 6, 4)) && validNIK(digits):
			return "nik", stop
		case c.card && (whole || sameSizes(g.sizes[:k+1], 4, 4, 4, 4) || sameSizes(g.sizes[:k+1], 4, 6, 5)) && validCard(digits):
			return "credit_card", stop
		case c.phone && validPhone(digits):
			kind, end = "phone_id", stop // a longer one may follow
		}
	}
	return kind, end
}

func sameSizes(have []int, want ...int) bool {
	if len(have) != len(want) {
		return false
	}
	for i := range want {
		if have[i] != want[i] {
			return false
		}
	}
	return true
}

func number(digits []byte) int {
	n := 0
	for _, b := range digits {
		n = n*10 + int(b-'0')
	}
	return n
}

// validNIK: province, regency, district, birth date (women: day plus 40), serial number.
func validNIK(d []byte) bool {
	province, regency, district := number(d[0:2]), number(d[2:4]), number(d[4:6])
	switch {
	case province >= 11 && province <= 19, province == 21, province >= 31 && province <= 36, province >= 51 && province <= 53,
		province >= 61 && province <= 65, province >= 71 && province <= 76, province == 81, province == 82, province >= 91 && province <= 97:
	default:
		return false
	}
	if regency < 1 || regency > 36 && regency < 71 || regency > 79 || district < 1 || district > 80 {
		return false
	}
	day, month := number(d[6:8]), number(d[8:10])
	if day > 40 {
		day -= 40
	}
	if month < 1 || month > 12 || day < 1 || day > [...]int{31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[month-1] {
		return false
	}
	return number(d[12:16]) != 0
}

// validCard: a known issuer and the check digit. 13, 14 and 19 digit cards are too rare
// to be worth the wrong hits.
func validCard(d []byte) bool {
	if len(d) != 15 && len(d) != 16 {
		return false
	}
	two, four := number(d[:2]), number(d[:4])
	known := two == 34 || two == 37
	if len(d) == 16 {
		known = d[0] == '4' || two >= 51 && two <= 55 || four >= 2221 && four <= 2720 || four == 6011 || four == 6013 ||
			two == 62 || two == 65 || four >= 6440 && four <= 6499 || four >= 3528 && four <= 3589 || four == 1946
	}
	return known && luhnValid(d) && bytes.Count(d, d[:1]) < len(d)
}

func luhnValid(digits []byte) bool {
	sum := 0
	for i := range digits {
		n := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return sum%10 == 0
}

// validPhone: an Indonesian mobile number, 08…, 628… or +628….
func validPhone(d []byte) bool {
	switch {
	case bytes.HasPrefix(d, []byte("08")):
		d = d[1:]
	case bytes.HasPrefix(d, []byte("628")):
		d = d[2:]
	default:
		return false
	}
	if len(d) < 9 || len(d) > 12 {
		return false
	}
	switch third := d[2]; d[1] {
	case '1', '8': // Telkomsel, Indosat, XL; Smartfren
		return third != '0'
	case '2':
		return third >= '1' && third <= '3'
	case '3':
		return third >= '1' && third <= '3' || third == '8'
	case '5':
		return third != '0' && third != '4'
	case '7':
		return third >= '7'
	case '9':
		return third >= '5'
	}
	return false
}

// ---- E-mail addresses -----------------------------------------------------------------

func isMailByte(b byte) bool {
	return isDigit(b) || isLetter(b) || b == '.' || b == '_' || b == '%' || b == '+' || b == '-'
}

// notDomains: file names such as logo@2x.png look like addresses.
var notDomains = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true, "avif": true, "ico": true, "css": true, "js": true,
	"mjs": true, "ts": true, "json": true, "map": true, "html": true, "php": true, "woff": true, "ttf": true, "scss": true, "vue": true, "tsx": true, "jsx": true,
}

func findEmails(text []byte, hits []dlpHit) []dlpHit {
	for from := 0; ; {
		i := bytes.IndexByte(text[from:], '@')
		if i < 0 {
			return hits
		}
		at := from + i
		from = at + 1
		start, end := at, at+1
		for start > 0 && at-start < 64 && isMailByte(text[start-1]) {
			start--
		}
		start = skipEscape(text, start, at)
		for end < len(text) && end-at < 254 && (isDigit(text[end]) || isLetter(text[end]) || text[end] == '.' || text[end] == '-') {
			end++
		}
		for end > at && (text[end-1] == '.' || text[end-1] == '-') {
			end--
		}
		if validEmail(text, start, at, end) {
			hits = append(hits, dlpHit{"email", start, end})
			from = end
		}
	}
}

// skipEscape leaves "\n" and "\u003e" in front of an address alone, so that masking does
// not break the string they are in.
func skipEscape(text []byte, start, at int) int {
	if start == 0 || text[start-1] != '\\' {
		return start
	}
	if text[start] == 'u' && start+5 <= at {
		return start + 5
	}
	return min(start+1, at)
}

func validEmail(text []byte, start, at, end int) bool {
	local, domain := text[start:at], string(text[at+1:max(end, at+1)])
	if len(local) == 0 || local[0] == '.' || local[len(local)-1] == '.' {
		return false
	}
	dot := strings.LastIndexByte(domain, '.')
	if dot < 1 || domain[0] == '-' || strings.Contains(domain, "..") {
		return false
	}
	top := domain[dot+1:]
	if len(top) < 2 || len(top) > 24 || notDomains[strings.ToLower(top)] || strings.IndexFunc(top, func(r rune) bool { return r < 'A' }) >= 0 {
		return false
	}
	// https://key@host is no address; neither are senders without a person behind them.
	if bytes.HasSuffix(text[:start], []byte("://")) {
		return false
	}
	switch strings.ToLower(string(local)) {
	case "git", "noreply", "no-reply", "donotreply":
		return false
	}
	return true
}

// ---- Masking --------------------------------------------------------------------------

// mask overwrites a hit without changing its length, so Content-Length stays right and a
// long answer can be masked while it passes. In a number that stands without quotes in
// JSON or a script, "*" would be a syntax error: zeros are used there.
func (h dlpHit) mask(text []byte, html bool) {
	value := text[h.start:h.end]
	filler := byte('*')
	if bareNumber(text, h, html) {
		filler = '0'
	}
	switch h.kind {
	case "nik":
		maskDigits(value, 6, 2, filler)
	case "credit_card":
		maskDigits(value, 0, 4, filler)
	case "phone_id":
		maskDigits(value, 3, 4, filler)
	case "email":
		at := bytes.IndexByte(value, '@')
		for i := min(1, at-1); i < at; i++ {
			value[i] = '*'
		}
	default:
		for i, b := range value {
			if isDigit(b) || isLetter(b) || b >= 0x80 && filler == '*' {
				value[i] = filler
			}
		}
	}
	if filler == '0' && value[0] == '0' && !isDigit(text[h.start-1]) {
		value[0] = '1' // 0123 is no number in JSON
	}
}

func maskDigits(value []byte, front, back int, filler byte) {
	total := 0
	for _, b := range value {
		if isDigit(b) {
			total++
		}
	}
	seen := 0
	for i, b := range value {
		if !isDigit(b) {
			continue
		}
		if seen++; seen > front && seen <= total-back {
			value[i] = filler
		}
	}
}

func bareNumber(text []byte, h dlpHit, html bool) bool {
	for _, b := range text[h.start:h.end] {
		if !isDigit(b) {
			return false
		}
	}
	if text[h.start] == '0' && h.end-h.start > 1 {
		return false
	}
	before := bytes.TrimRight(text[max(0, h.start-16):h.start], " \t\r\n")
	after := bytes.TrimLeft(text[h.end:min(len(text), h.end+16)], " \t\r\n")
	if len(before) == 0 || len(after) == 0 || bytes.IndexByte([]byte(",}]);"), after[0]) < 0 {
		return false
	}
	last := before[len(before)-1]
	if html { // in visible text "NIK: 3173…" is no code
		return last == ':' && len(before) > 1 && bytes.IndexByte([]byte(`"';`), before[len(before)-2]) >= 0
	}
	return bytes.IndexByte([]byte(":[,=("), last) >= 0
}
