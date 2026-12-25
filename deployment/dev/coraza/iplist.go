package main

// Large lists of addresses: the lookup structure and the files that the Console keeps
// up to date in the data folder.

import (
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// addressKey is what counters use for a visitor. An IPv6 customer owns at least a /64 and
// can take a new address for every request, so the whole /64 counts as one visitor.
func addressKey(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
}

// cidrSet answers "is this address in the list" for lists of any size: IPv4 as sorted
// ranges, IPv6 as one table of network addresses per prefix length in use.
type cidrSet struct {
	starts []uint32
	ends   []uint32
	v6     []v6Table
}

type v6Table struct {
	mask net.IPMask
	nets map[[16]byte]bool
}

func buildCIDRSet(cidrs []string) *cidrSet { return newCIDRSet(parseNets(cidrs)) }

func newCIDRSet(nets []*net.IPNet) *cidrSet {
	s := &cidrSet{}
	type span struct{ start, end uint32 }
	var v4 []span
	byLength := map[int]map[[16]byte]bool{}
	for _, n := range nets {
		if ip := n.IP.To4(); ip != nil && len(n.Mask) == net.IPv4len {
			start := binary.BigEndian.Uint32(ip)
			v4 = append(v4, span{start, start | ^binary.BigEndian.Uint32(n.Mask)})
			continue
		}
		ones, _ := n.Mask.Size()
		if byLength[ones] == nil {
			byLength[ones] = map[[16]byte]bool{}
		}
		byLength[ones][[16]byte(n.IP.To16())] = true
	}
	sort.Slice(v4, func(i, j int) bool { return v4[i].start < v4[j].start })
	for _, r := range v4 {
		if n := len(s.starts); n > 0 && (s.ends[n-1] == ^uint32(0) || r.start <= s.ends[n-1]+1) {
			s.ends[n-1] = max(s.ends[n-1], r.end)
			continue
		}
		s.starts, s.ends = append(s.starts, r.start), append(s.ends, r.end)
	}
	for ones, nets := range byLength {
		s.v6 = append(s.v6, v6Table{net.CIDRMask(ones, 128), nets})
	}
	return s
}

func (s *cidrSet) contains(ip net.IP) bool {
	if s == nil || ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		key := binary.BigEndian.Uint32(v4)
		i := sort.Search(len(s.starts), func(i int) bool { return s.starts[i] > key }) - 1
		return i >= 0 && key <= s.ends[i]
	}
	for _, t := range s.v6 {
		if masked := ip.Mask(t.mask); masked != nil && t.nets[[16]byte(masked)] {
			return true
		}
	}
	return false
}

func (s *cidrSet) size() int {
	if s == nil {
		return 0
	}
	n := len(s.starts)
	for _, t := range s.v6 {
		n += len(t.nets)
	}
	return n
}

// addressFile is a list in a file that is read again when it changes (engine.watch).
type addressFile struct {
	path  string
	parse func(content []byte) ([]string, error)

	mu    sync.Mutex
	stamp fileStamp
	known bool // the file existed the last time
	set   atomic.Pointer[cidrSet]
}

func newAddressFile(path string, parse func([]byte) ([]string, error)) *addressFile {
	f := &addressFile{path: path, parse: parse}
	f.refresh()
	return f
}

func (f *addressFile) contains(ip net.IP) bool { return f.set.Load().contains(ip) }

// refresh: a file that is gone means an empty list. A file that cannot be read or is
// damaged keeps the previous list, so that a half-written file never opens the door.
func (f *addressFile) refresh() {
	f.mu.Lock()
	defer f.mu.Unlock()
	stamp, err := stampOf(f.path)
	if os.IsNotExist(err) {
		if f.known {
			log.Printf("[aerish-coraza] %s is gone, its list is empty now", f.path)
		}
		f.known, f.stamp = false, fileStamp{}
		f.set.Store(&cidrSet{})
		return
	}
	if err == nil && f.known && stamp == f.stamp {
		return
	}
	var entries []string
	content, err := os.ReadFile(f.path)
	if err == nil {
		entries, err = f.parse(content)
	}
	if err != nil {
		if stamp != f.stamp {
			log.Printf("[aerish-coraza] %s cannot be used, keeping the previous list: %v", f.path, err)
		}
		f.stamp = stamp
		return
	}
	set := buildCIDRSet(entries)
	f.known, f.stamp = true, stamp
	f.set.Store(set)
	log.Printf("[aerish-coraza] %s: %d address ranges", f.path, set.size())
}

// parseAddressArray reads ["1.2.3.4","10.0.0.0/24"].
func parseAddressArray(content []byte) (list []string, err error) {
	err = json.Unmarshal(content, &list)
	return list, err
}

// parseFeed reads the Console's cache of a downloaded list: {"cidrs":[...]}.
func parseFeed(content []byte) ([]string, error) {
	var f struct {
		CIDRs []string `json:"cidrs"`
	}
	err := json.Unmarshal(content, &f)
	return f.CIDRs, err
}

// parseGeoMap reads the nginx "geo" files of the Console ("1.2.3.0/24 1;") and plain
// lists with one range per line. A line with another value than 1 is no entry.
func parseGeoMap(content []byte) ([]string, error) {
	var out []string
	for _, line := range strings.Split(string(content), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(strings.TrimRight(strings.TrimSpace(line), ";"))
		if len(fields) == 0 || strings.EqualFold(fields[0], "default") || strings.ContainsAny(fields[0], "{}$") || fields[0] == "geo" {
			continue
		}
		if len(fields) == 1 || fields[1] == "1" {
			out = append(out, fields[0])
		}
	}
	return out, nil
}

// dataFile returns the path of a file that lives next to sites.json unless env says so.
func dataFile(envName, sitesPath, name string) string {
	return env(envName, filepath.Join(filepath.Dir(sitesPath), name))
}
