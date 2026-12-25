package main

// Which country is an address in? The data is the two lists of the Console, one for IPv4
// and one for IPv6 (geonumber.go has the arithmetic for both).

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"container/heap"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// addressRange goes from start to end, both included.
type addressRange[N addressNumber[N]] struct {
	start, end N
	country    string
}
type countryRange = addressRange[num32]

// countryTable holds ranges in order. After arrange they do not overlap.
type countryTable struct {
	ranges []countryRange         // IPv4
	six    []addressRange[num128] // IPv6
}

// country returns the ISO code, "" when unknown.
func (d *countryTable) country(ip net.IP) string {
	if d == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return countryAt(d.ranges, num32(binary.BigEndian.Uint32(v4)))
	}
	if len(ip) != net.IPv6len {
		return ""
	}
	return countryAt(d.six, num128Of(ip))
}

func countryAt[N addressNumber[N]](ranges []addressRange[N], key N) string {
	i := sort.Search(len(ranges), func(i int) bool { return key.less(ranges[i].start) }) - 1
	if i >= 0 && !ranges[i].end.less(key) {
		return ranges[i].country
	}
	return ""
}

// countryCodes keeps one text per country. A code cut out of a line would keep that whole
// line in memory, and there are 600,000 lines.
type countryCodes map[string]string

// known returns the code, "" when it is none.
func (c countryCodes) known(country string) string {
	if code, ok := c[country]; ok {
		return code
	}
	code := strings.Clone(strings.ToUpper(strings.TrimSpace(country)))
	if len(code) != 2 || code == "ZZ" {
		return ""
	}
	c[code] = code
	return code
}

func addRange[N addressNumber[N]](ranges []addressRange[N], start, end N, country string) []addressRange[N] {
	if country == "" {
		return ranges
	}
	return append(ranges, addressRange[N]{start, end, country})
}

// arrange settles overlapping ranges. The smaller range wins, because a provider's large
// block is registered in one country while parts of it are used in others. Of two ranges
// with the same size the one that comes first in the file wins.
func arrange[N addressNumber[N]](all []addressRange[N]) []addressRange[N] {
	slices.SortStableFunc(all, func(a, b addressRange[N]) int {
		switch {
		case a.start.less(b.start):
			return -1
		case b.start.less(a.start):
			return 1
		}
		return 0
	})
	ranges := make([]addressRange[N], 0, len(all))
	open := &openRanges[N]{all: all} // those that cover the current position, smallest first
	var at N
	for i := 0; i < len(all) || open.Len() > 0; {
		if open.Len() == 0 && at.less(all[i].start) {
			at = all[i].start
		}
		for ; i < len(all) && !at.less(all[i].start); i++ {
			heap.Push(open, i)
		}
		best := all[open.order[0]]
		if best.end.less(at) {
			heap.Pop(open)
			continue
		}
		until := best.end
		if i < len(all) && !until.less(all[i].start) {
			until = all[i].start.previous()
		}
		ranges = cover(ranges, at, until, best.country)
		if until == until.last() {
			break // nothing comes after the last address there is
		}
		at = until.next()
	}
	return ranges
}

// cover appends a range, or extends the last one when nothing changes.
func cover[N addressNumber[N]](ranges []addressRange[N], start, end N, country string) []addressRange[N] {
	if n := len(ranges); n > 0 && ranges[n-1].country == country && ranges[n-1].end.next() == start {
		ranges[n-1].end = end
		return ranges
	}
	return append(ranges, addressRange[N]{start, end, country})
}

// openRanges is a heap of positions in all.
type openRanges[N addressNumber[N]] struct {
	all   []addressRange[N]
	order []int
}

func (o *openRanges[N]) Len() int      { return len(o.order) }
func (o *openRanges[N]) Swap(i, j int) { o.order[i], o.order[j] = o.order[j], o.order[i] }
func (o *openRanges[N]) Push(x any)    { o.order = append(o.order, x.(int)) }
func (o *openRanges[N]) Less(i, j int) bool {
	a, b := o.all[o.order[i]], o.all[o.order[j]]
	if sizeA, sizeB := a.end.minus(a.start), b.end.minus(b.start); sizeA != sizeB {
		return sizeA.less(sizeB)
	}
	return o.order[i] < o.order[j]
}
func (o *openRanges[N]) Pop() any {
	last := o.order[len(o.order)-1]
	o.order = o.order[:len(o.order)-1]
	return last
}

// parseCountryTable reads an IPv4 list of the Console, or an operator's own list, which may
// have both kinds of addresses.
func parseCountryTable(content []byte) (*countryTable, error) {
	d := &countryTable{}
	if text, err := gunzipped(content); err != nil {
		return nil, err
	} else if text != nil {
		if d.ranges, err = readDeltas(text, readDelta); err != nil {
			return nil, err
		}
	} else {
		d.readRanges(bytes.NewReader(content))
	}
	return d.arranged()
}

// parseCountryTable6 reads the IPv6 list of the Console.
func parseCountryTable6(content []byte) (*countryTable, error) {
	text, err := gunzipped(content)
	if err != nil {
		return nil, err
	}
	if text == nil {
		return nil, errors.New("not a gzip file")
	}
	d := &countryTable{}
	if d.six, err = readDeltas(text, readDelta6); err != nil {
		return nil, err
	}
	return d.arranged()
}

func (d *countryTable) arranged() (*countryTable, error) {
	if len(d.ranges)+len(d.six) == 0 {
		return nil, errors.New("no country ranges in it")
	}
	d.ranges, d.six = arrange(d.ranges), arrange(d.six)
	return d, nil
}

// gunzipped opens a gzip file; nil when it is none.
func gunzipped(content []byte) (io.Reader, error) {
	if !bytes.HasPrefix(content, []byte{0x1f, 0x8b}) {
		return nil, nil
	}
	return gzip.NewReader(bytes.NewReader(content))
}

// readDeltas reads the Console's compact list: "<gap to the previous end>,<length>,<CC>".
//
// A line with an unusable country is left out. A line whose numbers cannot be read makes
// the whole list useless: every line counts from the one before, so all addresses after it
// would get a wrong country. The table that is in use then stays in use.
func readDeltas[N addressNumber[N]](r io.Reader, read func(line string, previous N, first bool) (start, end N, country string, ok bool)) ([]addressRange[N], error) {
	var ranges []addressRange[N]
	var previous N
	codes, first := countryCodes{}, true
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		start, end, country, ok := read(sc.Text(), previous, first)
		if !ok {
			return nil, errors.New("damaged line: " + strconv.Quote(sc.Text()))
		}
		ranges = addRange(ranges, start, end, codes.known(country))
		previous, first = end, false
	}
	return ranges, sc.Err()
}

// readDelta reads a line of the IPv4 list. The gap is negative when a range begins before
// the previous one ends.
func readDelta(line string, previous num32, first bool) (start, end num32, country string, ok bool) {
	f := strings.Split(line, ",")
	if len(f) != 3 {
		return 0, 0, "", false
	}
	gap, err1 := strconv.ParseInt(f[0], 10, 64)
	length, err2 := strconv.ParseInt(f[1], 10, 64)
	const most = 0xFFFFFFFF
	if err1 != nil || err2 != nil || gap < -most || gap > most || length < 0 || length > most {
		return 0, 0, "", false
	}
	from := gap
	if !first {
		from += int64(previous) + 1
	}
	to := from + length
	return num32(from), num32(to), f[2], from >= 0 && to <= most
}

// readDelta6 reads a line of the IPv6 list, which has no ranges inside others.
func readDelta6(line string, previous num128, first bool) (start, end num128, country string, ok bool) {
	f := strings.Split(line, ",")
	if len(f) != 3 {
		return start, end, "", false
	}
	start, ok1 := parseNum128(f[0])
	length, ok2 := parseNum128(f[1])
	if !first && ok1 {
		if previous == previous.last() {
			return start, end, "", false
		}
		start, ok1 = start.plus(previous.next())
	}
	end, ok3 := start.plus(length)
	return start, end, f[2], ok1 && ok2 && ok3
}

// readRanges reads an operator's own list: "1.0.0.0/24,AU" or "1.0.0.0-1.0.0.255 AU", and
// the same with IPv6 addresses.
func (d *countryTable) readRanges(r io.Reader) {
	codes := countryCodes{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.FieldsFunc(sc.Text(), func(c rune) bool { return c == ',' || c == ' ' || c == '\t' })
		if len(f) != 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		var from, to net.IP
		if a, b, ok := strings.Cut(f[0], "-"); ok {
			from, to = net.ParseIP(a), net.ParseIP(b)
		} else if nets := parseNets([]string{f[0]}); len(nets) == 1 {
			from, to = nets[0].IP, lastAddress(nets[0])
		}
		if from == nil || to == nil || bytes.Compare(from.To16(), to.To16()) > 0 {
			continue
		}
		code, from4, to4 := codes.known(f[1]), from.To4(), to.To4()
		if from4 != nil && to4 != nil {
			d.ranges = addRange(d.ranges, num32(binary.BigEndian.Uint32(from4)), num32(binary.BigEndian.Uint32(to4)), code)
		} else if from4 == nil && to4 == nil {
			d.six = addRange(d.six, num128Of(from), num128Of(to), code)
		}
	}
}

func lastAddress(n *net.IPNet) net.IP {
	last := slices.Clone(n.IP)
	for i := range last {
		last[i] |= ^n.Mask[i]
	}
	return last
}

// countryData is the lists in use. IPv4 and IPv6 are looked after separately: an operator's
// own list with only one kind of address leaves the Console's list in use for the other.
type countryData struct {
	table  atomic.Pointer[countryTable] // for IPv4
	table6 atomic.Pointer[countryTable] // for IPv6

	mu   sync.Mutex
	four countrySource
	six  countrySource
}

// countrySource is where the ranges for one kind of address may come from.
type countrySource struct {
	kind   string        // for the log
	files  []countryFile // the first usable one wins
	from   string
	stamps map[string]fileStamp
}

type countryFile struct {
	path  string
	parse func([]byte) (*countryTable, error)
}

// newCountryData: GEOIP_DB and GEOIP_CIDR_FILE name another list. When that file does not
// exist, the copy that the Console puts into the data folder is used, so a compose file
// with an old path does not switch country rules off.
func newCountryData(sitesPath string) *countryData {
	var own []countryFile
	for _, name := range []string{"GEOIP_DB", "GEOIP_CIDR_FILE"} {
		if path := env(name, ""); strings.HasSuffix(strings.ToLower(path), ".mmdb") {
			log.Printf("[aerish-coraza] %s: the .mmdb format is not supported, use the Console's country list", name)
		} else if path != "" {
			own = append(own, countryFile{path, parseCountryTable})
		}
	}
	folder := filepath.Join(filepath.Dir(sitesPath), "geo")
	c := &countryData{
		four: countrySource{kind: "IPv4", stamps: map[string]fileStamp{},
			files: append(slices.Clone(own), countryFile{filepath.Join(folder, "ip-country-ipv4.csv.gz"), parseCountryTable})},
		six: countrySource{kind: "IPv6", stamps: map[string]fileStamp{},
			files: append(own, countryFile{filepath.Join(folder, "ip-country-ipv6.csv.gz"), parseCountryTable6})},
	}
	c.refresh()
	return c
}

func (c *countryData) refresh() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.four.refresh(&c.table, func(t *countryTable) int { t.six = nil; return len(t.ranges) })
	c.six.refresh(&c.table6, func(t *countryTable) int { t.ranges = nil; return len(t.six) })
}

// refresh reads the first usable file when it is new. keep leaves only the ranges that
// this source is for and counts them.
func (s *countrySource) refresh(table *atomic.Pointer[countryTable], keep func(*countryTable) int) {
	for _, file := range s.files {
		stamp, err := stampOf(file.path)
		if err != nil {
			continue
		}
		if stamp == s.stamps[file.path] {
			if file.path == s.from {
				return
			}
			continue // it was unusable when it was read
		}
		s.stamps[file.path] = stamp
		var fresh *countryTable
		content, err := os.ReadFile(file.path)
		if err == nil {
			fresh, err = file.parse(content)
		}
		if err != nil {
			log.Printf("[aerish-coraza] country data %s cannot be used: %v", file.path, err)
			continue
		}
		n := keep(fresh)
		if n == 0 {
			continue // an operator's list with only the other kind of address
		}
		table.Store(fresh)
		if s.from != file.path {
			delete(s.stamps, s.from) // read again when this one is taken away
			s.from = file.path
		}
		log.Printf("[aerish-coraza] country data: %d %s ranges from %s", n, s.kind, file.path)
		return
	}
}

// loaded: without IPv4 data country rules do nothing. Without IPv6 data the country of
// an IPv6 address is unknown, and the rule of the site for that case decides.
func (c *countryData) loaded() bool  { return c != nil && c.table.Load() != nil }
func (c *countryData) loaded6() bool { return c != nil && c.table6.Load() != nil }

// country is "" for private addresses too. A list may have entries for some of them, which
// say nothing about a visitor.
func (c *countryData) country(ip net.IP) string {
	if c == nil || ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	if ip.To4() == nil {
		return c.table6.Load().country(ip)
	}
	return c.table.Load().country(ip)
}

type geoBlockCfg struct {
	Mode      string   `json:"mode"`      // off | block | allow
	Countries []string `json:"countries"` // ISO codes
	Unknown   string   `json:"unknown"`   // allow | block; missing = allow in block mode, block in allow mode
}

func (g geoBlockCfg) active() bool {
	return strings.EqualFold(g.Mode, "block") || strings.EqualFold(g.Mode, "allow")
}

// refusal says why the country rule refuses ip, "" = it does not. Without country data
// the rule does nothing: it must not lock everybody out of a site. /status, --validate and
// the Console say so. Private addresses have no country and are never refused.
func (c *countryData) refusal(g geoBlockCfg, ip net.IP) string {
	if !g.active() || !c.loaded() || ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	country := c.country(ip)
	allowMode := strings.EqualFold(g.Mode, "allow")
	if country == "" {
		if strings.EqualFold(g.Unknown, "block") || allowMode && !strings.EqualFold(g.Unknown, "allow") {
			return "the country of the address is unknown"
		}
		return ""
	}
	for _, listed := range g.Countries {
		if strings.EqualFold(strings.TrimSpace(listed), country) {
			if allowMode {
				return ""
			}
			return "country " + country + " is blocked"
		}
	}
	if allowMode {
		return "country " + country + " is not in the list of allowed countries"
	}
	return ""
}
