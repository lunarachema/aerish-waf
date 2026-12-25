package main

// Installation-wide settings the Console writes next to sites.json
// (engine-settings.json): block-page branding, threat-feed switches, the control-port
// key and the temporary self-test key. Polled by engine.watch. A missing file means
// defaults; a damaged one keeps the last good settings.

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type engineSettings struct {
	// ControlKey authorises POST /validate on the control port (header X-Aerish-Key).
	ControlKey string `json:"control_key"`
	Selftest   struct {
		Key       string `json:"key"`        // header X-Aerish-Selftest
		ExpiresAt int64  `json:"expires_at"` // unix seconds
	} `json:"selftest"`
	BlockPage struct {
		OrgName    string `json:"org_name"`
		Contact    string `json:"contact"`
		SupportURL string `json:"support_url"`
		Language   string `json:"language"` // auto | id | en
		Note       string `json:"note"`
	} `json:"block_page"`
	Threat struct {
		// nil = follow THREAT_INTEL_ENFORCE.
		EnforceFeeds *bool `json:"enforce_feeds"`
		EnforceBans  *bool `json:"enforce_bans"`
	} `json:"threat"`
	// AutoBan: an address that ran into Blocks attack blocks within WindowMinutes is
	// refused for BanMinutes (bans.go). Zero numbers mean the defaults 10, 10 and 60.
	AutoBan struct {
		Enabled       bool     `json:"enabled"`
		Blocks        int      `json:"blocks"`
		WindowMinutes int      `json:"window_minutes"`
		BanMinutes    int      `json:"ban_minutes"`
		Exempt        []string `json:"exempt"`
	} `json:"auto_ban"`
}

type settingsStore struct {
	path string
	cur  atomic.Pointer[engineSettings]

	mu    sync.Mutex
	stamp fileStamp
}

func newSettingsStore(sitesPath string) *settingsStore {
	s := &settingsStore{path: env("ENGINE_SETTINGS", filepath.Join(filepath.Dir(sitesPath), "engine-settings.json"))}
	s.cur.Store(&engineSettings{})
	s.refresh()
	return s
}

// get never returns nil. Callers must not change the result.
func (s *settingsStore) get() *engineSettings { return s.cur.Load() }

// refresh loads the file when it changed since the last call.
func (s *settingsStore) refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	stamp, err := stampOf(s.path)
	if err != nil || stamp == s.stamp {
		return
	}
	s.stamp = stamp
	b, err := os.ReadFile(s.path)
	next := &engineSettings{}
	if err == nil {
		err = json.Unmarshal(b, next)
	}
	if err != nil {
		log.Printf("[aerish-coraza] engine settings not loaded, keeping the previous ones: %v", err)
		return
	}
	s.cur.Store(next)
}

// controlKeyValid guards the control port. A key this process does not know yet may
// have been written a moment ago, so the file is looked at once more before refusing.
func (s *settingsStore) controlKeyValid(key string) bool {
	if sameSecret(key, s.get().ControlKey) {
		return true
	}
	s.refresh()
	return sameSecret(key, s.get().ControlKey)
}

func (s *settingsStore) selftestKeyValid(key string) bool {
	st := s.get().Selftest
	return len(st.Key) >= 32 && sameSecret(key, st.Key) && time.Now().Unix() < st.ExpiresAt
}

func sameSecret(given, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(given), []byte(want)) == 1
}

// fileStamp tells whether a file was replaced. Take it before reading the file: a
// change during the read then shows up as another stamp next time.
type fileStamp struct {
	modified int64
	size     int64
}

func stampOf(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{fi.ModTime().UnixNano(), fi.Size()}, nil
}
