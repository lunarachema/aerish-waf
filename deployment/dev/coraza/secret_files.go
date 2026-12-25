package main

// @secretFile is @pmFromFile for the lists of files that only an attacker asks for
// (CRS 930120, 930121 and 930130). The lists of CRS 4.25 also have names that occur in honest
// addresses and texts: "aplikasi.git/" in the address of a repository, config.json that a
// page loads, /proc/ and /sys/ as folders of a website, "/var/www/app" in instructions.

import (
	"slices"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	ahocorasick "github.com/petar-dambovaliev/aho-corasick"
)

type fileOperator struct {
	names  []string
	search ahocorasick.AhoCorasick
}

// Every site has the same lists.
var fileLists sync.Map // name -> func() (*fileOperator, error)

func newFileOperator(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	build, _ := fileLists.LoadOrStore(o.Arguments, sync.OnceValues(func() (*fileOperator, error) {
		list, err := crsList(o.Arguments)
		if err != nil {
			return nil, err
		}
		names := secretFileNames(list, o.Arguments)
		builder := ahocorasick.NewAhoCorasickBuilder(ahocorasick.Opts{AsciiCaseInsensitive: true, MatchKind: ahocorasick.StandardMatch})
		return &fileOperator{names, builder.Build(names)}, nil
	}))
	return build.(func() (*fileOperator, error))()
}

// secretFileNames changes the list of CRS.
func secretFileNames(list []string, file string) []string {
	names := slices.DeleteFunc(slices.Clone(list), func(name string) bool {
		switch name {
		case "/proc/", "/sys/": // the real files in there have lines of their own: proc/self, sys/class
			return true
		case "config.json": // pages built with Angular, React and Vue load it when they start
			return file == "restricted-files.data"
		}
		return false
	})
	// CRS 4.7 still had these.
	for _, name := range []string{".env", ".docker", "sftp-config.json", "ormconfig.json", "tsconfig.json"} {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

func (o *fileOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	found := o.search.IterOverlapping(value)
	for match := found.Next(); match != nil; match = found.Next() {
		if asksForFile(value, match.Start(), match.End()) {
			tx.CaptureField(0, value[match.Start():match.End()])
			return true
		}
	}
	return false
}

// asksForFile: does value[start:end], a name of the list, stand where a file is opened?
func asksForFile(value string, start, end int) bool {
	name := strings.ToLower(value[start:end])
	if name[0] == '.' {
		if strings.HasSuffix(name, "/") && start > 0 && isWordByte(value[start-1]) {
			return false // aplikasi.git/ is not the folder .git/
		}
		switch name {
		case ".env", ".pass", ".passwd", ".pwd", ".fish":
			if end < len(value) && isLetter(value[end]) {
				return false // .environment, .passport
			}
		}
	}
	if !isProse(value) {
		return true
	}
	// In a sentence only a path counts, and the folder of a website is none to read. The
	// rules decode with normalizePathWin, which makes "cat/etc/passwd" of "cat /etc/passwd".
	from := strings.LastIndexAny(value[:start], " \t\r\n\"'`=<>()[]{},;|") + 1
	path := strings.ToLower(value[from:end])
	switch {
	case name == "var/www" || strings.HasPrefix(path, "http"):
		return false
	case strings.Contains(strings.TrimSuffix(name, "/"), "/"):
		return strings.HasSuffix(path[:start-from], "/") || name[0] == '/'
	}
	return strings.Contains(path, "/") && (strings.IndexByte("/~.$%\\", path[0]) >= 0 || strings.Contains(path, ":/") || strings.Contains(path, "../"))
}
