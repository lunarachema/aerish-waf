package main

// The last settings of each site that worked, in a file (LAST_GOOD_FILE). A running engine
// keeps them in memory when new ones are refused. Without the file a restart, or a new pod,
// would only have the refused ones, and the site would be gone. The same file stands in for
// sites.json when that cannot be read at all after a restart.
//
// A site that was removed is removed from the file too, and an exception that has expired
// stays expired, because the settings are compiled anew. Old settings can be less strict
// than what the owner wants now, so /status and the Console say when they are in use.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
)

// goodSite is one site of the file, in the words of sites.json. A site of the ingress
// controller and one of the Console never stand in for each other.
type goodSite struct {
	Ingress  bool            `json:"ingress,omitempty"`
	Settings json.RawMessage `json:"settings"`
}

type lastGood struct {
	path    string
	sites   atomic.Pointer[map[string]goodSite] // by domain; never changed, only replaced
	content []byte                              // of the file; guarded by engine.loadMu
	err     atomic.Pointer[string]
}

// lastGoodFromEnv returns nil when nothing is kept.
func lastGoodFromEnv() *lastGood {
	path := strings.TrimSpace(env("LAST_GOOD_FILE", ""))
	if path == "" {
		return nil
	}
	l := &lastGood{path: path}
	sites := map[string]goodSite{}
	content, err := os.ReadFile(path)
	if err == nil {
		if err = json.Unmarshal(content, &sites); err == nil {
			l.content = content
		} else {
			sites = map[string]goodSite{}
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	l.sites.Store(&sites)
	l.note(err)
	return l
}

func (l *lastGood) note(err error) {
	message := ""
	if err != nil {
		message = err.Error()
	}
	if old := l.err.Swap(&message); message != "" && (old == nil || *old != message) {
		log.Printf("[aerish-coraza] the last good settings (LAST_GOOD_FILE): %v", err)
	}
}

func (l *lastGood) problem() string {
	if l == nil {
		return ""
	}
	return *l.err.Load()
}

// site returns the settings that worked for a site whose current ones are refused.
func (l *lastGood) site(entry siteEntry) (s site, raw json.RawMessage, ok bool) {
	if l == nil {
		return s, nil, false
	}
	good, ok := (*l.sites.Load())[entry.domain()]
	if !ok || good.Ingress != entry.ingress || json.Unmarshal(good.Settings, &s) != nil || hostOnly(s.Domain) != entry.domain() {
		return s, nil, false
	}
	return s, good.Settings, true
}

// all returns every site of the Console with the settings that worked, as a list like
// sites.json. nil = none.
func (l *lastGood) all() ([]byte, []siteEntry) {
	if l == nil {
		return nil, nil
	}
	sites := *l.sites.Load()
	var list []json.RawMessage
	for _, domain := range slices.Sorted(maps.Keys(sites)) {
		if !sites[domain].Ingress {
			list = append(list, sites[domain].Settings)
		}
	}
	content, err := json.Marshal(list)
	if err != nil || len(list) == 0 {
		return nil, nil
	}
	entries, err := decodeSites(content)
	if err != nil {
		return nil, nil
	}
	return content, entries
}

// save keeps what rt serves. A site that is configured but not served keeps what it had. The
// file of the ingress controller may arrive after the first load, and until then its sites
// are not removed, only unknown.
func (l *lastGood) save(rt *router, ingressKnown bool) {
	if l == nil {
		return
	}
	sites := map[string]goodSite{}
	for domain, old := range *l.sites.Load() {
		if ingress, configured := rt.owned[domain]; configured && ingress == old.Ingress || old.Ingress && !ingressKnown {
			sites[domain] = old
		}
	}
	for _, sh := range rt.handlers {
		if len(sh.raw) > 0 {
			sites[sh.domain] = goodSite{Ingress: rt.owned[sh.domain], Settings: sh.raw}
		}
	}
	content, err := json.Marshal(sites) // sorted, without the spaces of the original
	if err == nil && !bytes.Equal(content, l.content) {
		if err = replaceFile(l.path, content); err == nil {
			l.content = content
		}
	}
	l.note(err)
	l.sites.Store(&sites)
}

// replaceFile writes a file in one step, so that a crash leaves the old one. Only this user
// may read it: settings hold addresses of servers and hashes of passwords.
func replaceFile(path string, content []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".last-good-*")
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
