package main

// Lists that apply to every site or are shared by the sites: VPN and Tor networks, the
// Console's global blocklist, reputation feeds and the bans set in the Console. The
// Console writes all these files; engine.watch reads them again when they change.

import (
	"net"
	"strings"
)

type vpnBlockCfg struct {
	Enabled    bool     `json:"enabled"`
	Level      string   `json:"level"`       // standard | strict (data centres too)
	ExtraCIDRs []string `json:"extra_cidrs"` // for this site only
}

// Tor exits and anonymous hosting that are refused even before the first download.
var vpnSeed = buildCIDRSet([]string{"185.220.100.0/22", "185.220.101.0/24", "193.218.118.0/24"})

type addressLists struct {
	countries   *countryData
	tor         *addressFile
	datacenters *addressFile
	global      *addressFile
	feeds       *addressFile
	bans        *addressFile
}

func newAddressLists(sitesPath string) *addressLists {
	feedDir := env("VPN_FEED_DIR", "")
	threatDir := env("THREAT_FEED_DIR", env("MODSEC_DIR", ""))
	in := func(dir, envName, name string) string {
		if dir != "" {
			return env(envName, strings.TrimRight(dir, "/")+"/"+name)
		}
		return dataFile(envName, sitesPath, name)
	}
	return &addressLists{
		countries:   newCountryData(sitesPath),
		tor:         newAddressFile(in(feedDir, "VPN_TOR_FEED", "tor-exit-nodes.json"), parseFeed),
		datacenters: newAddressFile(in(feedDir, "VPN_DC_FEED", "datacenter-cidrs.json"), parseFeed),
		global:      newAddressFile(dataFile("GLOBAL_BLOCKLIST_FILE", sitesPath, "global-blocklist.json"), parseAddressArray),
		feeds:       newAddressFile(in(threatDir, "THREAT_FEED_FILE", "threat-intel-blocklist.conf"), parseGeoMap),
		bans:        newAddressFile(in(threatDir, "AUTOBAN_FEED_FILE", "auto-ban-blocklist.conf"), parseGeoMap),
	}
}

func (l *addressLists) refresh() {
	l.countries.refresh()
	for _, f := range []*addressFile{l.tor, l.datacenters, l.global, l.feeds, l.bans} {
		f.refresh()
	}
}

// check is the gate before the site's own rules. enforce says whether feeds and Console
// bans block or are only loaded.
// trusted visitors are measured only against what the owner blocked by hand.
func (l *addressLists) check(s *siteHandler, ip net.IP, enforce threatSwitches, trusted bool) *refusal {
	if trusted {
		enforce.feeds = false
	} else if reason := l.countries.refusal(s.geo, ip); reason != "" {
		return refuse("geo_block", reason)
	}
	if s.vpn.Enabled && !trusted {
		switch {
		case l.tor.contains(ip):
			return refuse("tor", "a Tor exit node")
		case vpnSeed.contains(ip), s.vpnExtra.contains(ip):
			return refuse("vpn_block", "a VPN or proxy network")
		case strings.EqualFold(s.vpn.Level, "strict") && l.datacenters.contains(ip):
			return refuse("vpn_block", "a data centre network")
		}
	}
	switch {
	case l.global.contains(ip):
		return refuse("global_blocklist", "on the global blocklist")
	case enforce.feeds && l.feeds.contains(ip):
		return refuse("threat_feed", "on a list of known attackers")
	case enforce.bans && l.bans.contains(ip):
		return refuse("temp_ban", "banned in the Console")
	}
	return nil
}

// threatSwitches: the Console's settings win over THREAT_INTEL_ENFORCE.
type threatSwitches struct{ feeds, bans bool }

func (s *engineSettings) threatSwitches() threatSwitches {
	fromEnv := envTrue("THREAT_INTEL_ENFORCE")
	out := threatSwitches{fromEnv, fromEnv}
	if s.Threat.EnforceFeeds != nil {
		out.feeds = *s.Threat.EnforceFeeds
	}
	if s.Threat.EnforceBans != nil {
		out.bans = *s.Threat.EnforceBans
	}
	return out
}

// envTrue accepts the same words as the Console.
func envTrue(name string) bool {
	switch strings.ToLower(strings.TrimSpace(env(name, ""))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
