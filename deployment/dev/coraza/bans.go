package main

// Temporary bans: an address that runs into the attack inspection again and again is
// refused on every site for a while. Off unless the owner switched it on (auto_ban in
// engine-settings.json). The bans live in this process, and a restart forgets them, unless
// the engines have a Redis to share them (bans_shared.go).

import (
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

// maxOffenders bounds the memory of an attack from very many addresses.
const maxOffenders = 50000

type offender struct {
	ip          string // as it is shown; one address of an IPv6 /64
	windowStart time.Time
	blocks      int
	since       time.Time
	until       time.Time // zero = not banned
	reason      string
	shared      bool // all engines know the ban
}

func (o *offender) banned(now time.Time) bool { return o.until.After(now) }

type banList struct {
	now     func() time.Time
	trusted trustedProxies

	mu        sync.Mutex
	offenders map[string]*offender // by addressKey
	settings  *engineSettings      // that exempt was built from
	exempt    *cidrSet
	shared    *sharedBans // nil = only this process
}

func newBanList(trusted trustedProxies) *banList {
	return &banList{now: time.Now, trusted: trusted, offenders: map[string]*offender{}}
}

// check refuses banned addresses. Switching auto_ban off ends all bans.
func (b *banList) check(s *engineSettings, ip net.IP) *refusal {
	if !s.AutoBan.Enabled || ip == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	o := b.offenders[addressKey(ip)]
	if o == nil || !o.banned(b.now()) || b.isExempt(s, ip) {
		return nil
	}
	return refuse("temp_ban", "banned after repeated attacks")
}

// attack counts a request that the inspection blocked.
func (b *banList) attack(s *engineSettings, ip net.IP, threat string) {
	if !s.AutoBan.Enabled || ip == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.isExempt(s, ip) {
		return
	}
	now := b.now()
	window := minutesOr(s.AutoBan.WindowMinutes, 10)
	key := addressKey(ip)
	o := b.offenders[key]
	if o == nil {
		if len(b.offenders) >= maxOffenders && !b.forget(now, window) {
			return
		}
		o = &offender{ip: ip.String(), windowStart: now}
		b.offenders[key] = o
	}
	if o.banned(now) {
		return // requests that were already on their way
	}
	if now.Sub(o.windowStart) >= window {
		o.windowStart, o.blocks = now, 0
	}
	o.blocks++
	limit := s.AutoBan.Blocks
	if limit < 1 {
		limit = 10
	}
	duration := minutesOr(s.AutoBan.BanMinutes, 60)
	if o.blocks >= limit {
		o.since, o.until, o.reason, o.shared = now, now.Add(duration), threat, false
	}
	if b.shared != nil {
		b.shared.count(key, attackCount{attacks: 1, limit: limit, window: window, duration: duration, ip: o.ip, reason: threat})
	}
}

func minutesOr(minutes, fallback int) time.Duration {
	if minutes < 1 {
		minutes = fallback
	}
	return time.Duration(minutes) * time.Minute
}

// isExempt: a ban of our own proxy would take every site offline.
func (b *banList) isExempt(s *engineSettings, ip net.IP) bool {
	if b.settings != s {
		b.settings, b.exempt = s, buildCIDRSet(s.AutoBan.Exempt)
	}
	return ip.IsLoopback() || matchNet(b.trusted.web, ip) || matchNet(b.trusted.peers, ip) || b.exempt.contains(ip)
}

// forget drops what no longer matters and reports whether there is room again.
func (b *banList) forget(now time.Time, window time.Duration) bool {
	for key, o := range b.offenders {
		if !o.banned(now) && now.Sub(o.windowStart) >= window {
			delete(b.offenders, key)
		}
	}
	if len(b.offenders) < maxOffenders {
		return true
	}
	for key, o := range b.offenders { // nothing is old: drop somebody who is not banned
		if !o.banned(now) {
			delete(b.offenders, key)
			return true
		}
	}
	return false
}

type banInfo struct {
	IP     string `json:"ip"`
	Since  string `json:"since"`
	Until  string `json:"until"`
	Reason string `json:"reason"` // threat of the last attack
	Blocks int    `json:"blocks"`
}

func (b *banList) list(s *engineSettings) []banInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []banInfo{}
	for _, o := range b.offenders {
		if s.AutoBan.Enabled && o.banned(b.now()) {
			out = append(out, banInfo{o.ip, o.since.UTC().Format(time.RFC3339), o.until.UTC().Format(time.RFC3339), o.reason, o.blocks})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Since > out[j].Since || out[i].Since == out[j].Since && out[i].IP < out[j].IP
	})
	return out
}

// lift ends a ban, on all engines that share theirs, and forgets the attacks before it.
func (b *banList) lift(ip net.IP) bool {
	b.mu.Lock()
	key := addressKey(ip)
	o := b.offenders[key]
	delete(b.offenders, key)
	known := o != nil && o.banned(b.now())
	shared := b.shared
	b.mu.Unlock()
	if shared != nil {
		known = shared.lift(key) || known
	}
	return known
}

// handleBans answers GET /bans and DELETE /bans/<ip> on the control port.
func (e *engine) handleBans(w http.ResponseWriter, r *http.Request) {
	given := r.PathValue("ip")
	switch {
	case r.Method == http.MethodGet && given == "":
		writeJSON(w, http.StatusOK, map[string][]banInfo{"bans": e.bans.list(e.settings.get())})
	case r.Method == http.MethodDelete && given != "":
		ip := net.ParseIP(given)
		if ip == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not an IP address"})
		} else if !e.bans.lift(ip) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "this address is not banned"})
		} else {
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use GET /bans or DELETE /bans/<ip>"})
	}
}
