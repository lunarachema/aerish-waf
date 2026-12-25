package main

import (
	"bytes"
	"compress/gzip"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func gzipped(text string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(text))
	_ = z.Close()
	return b.Bytes()
}

// The list has a country for 192.168.0.0, and visitors from the office were shown in Australia.
func TestPrivateAddressesHaveNoCountry(t *testing.T) {
	c := &countryData{}
	c.table.Store(&countryTable{ranges: []countryRange{{0, 1<<32 - 1, "AU"}}})
	for ip, want := range map[string]string{
		"192.168.1.5": "", "10.0.0.1": "", "172.18.0.1": "", "::ffff:192.168.1.5": "", "127.0.0.1": "", "169.254.1.1": "",
		"fd00::1": "", "192.169.0.1": "AU", "172.32.0.1": "AU", "8.8.8.8": "AU",
	} {
		if got := c.country(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %q instead of %q", ip, got, want)
		}
	}
}

// The list that ships with the Console has ranges inside other ranges.
func TestShippedCountryList(t *testing.T) {
	content, err := os.ReadFile("../../local/console/data/ip-country-ipv4.csv.gz")
	if os.IsNotExist(err) {
		t.Skip("the Console is not next to the engine")
	}
	table, err := parseCountryTable(content)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(table.ranges); n < 200000 {
		t.Errorf("only %d ranges", n)
	}
	for i := 1; i < len(table.ranges); i++ {
		if table.ranges[i].start <= table.ranges[i-1].end || table.ranges[i].end < table.ranges[i].start {
			t.Fatalf("not in order: %+v, %+v", table.ranges[i-1], table.ranges[i])
		}
	}
	for ip, want := range map[string]string{
		"103.10.66.1": "ID", "8.8.8.8": "US",
		"2.58.197.14": "DE", "2.58.197.15": "BE", "2.58.197.16": "DE", // one address inside a German block
		"13.128.15.255": "US", "13.128.16.0": "MX", "13.128.32.0": "CL",
		"10.0.0.1": "", "255.255.255.255": "",
	} {
		if got := table.country(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %q instead of %q", ip, got, want)
		}
	}
}

func TestOverlappingCountries(t *testing.T) {
	for _, c := range []struct {
		title string
		file  []byte
		want  map[string]string
	}{
		{"small inside large", []byte("1.0.0.0/16,US\n1.0.5.0/24,ID\n1.0.5.7/32,SG\n"),
			map[string]string{"1.0.4.255": "US", "1.0.5.0": "ID", "1.0.5.7": "SG", "1.0.5.8": "ID", "1.0.6.0": "US", "1.1.0.0": ""}},
		{"order in the file does not matter", []byte("1.0.5.0/24,ID\n1.0.0.0/16,US\n"), map[string]string{"1.0.5.9": "ID", "1.0.6.0": "US"}},
		{"same range twice", []byte("1.0.0.0/24,ID\n1.0.0.0/24,US\n"), map[string]string{"1.0.0.9": "ID"}},
		{"partly", []byte("1.0.0.0-1.0.0.99 ID\n1.0.0.50-1.0.0.250 US\n"), map[string]string{"1.0.0.60": "ID", "1.0.0.100": "US"}},
		{"to the last address", []byte("0.0.0.0/0,US\n255.255.255.255/32,ID\n"), map[string]string{"0.0.0.0": "US", "255.255.255.254": "US", "255.255.255.255": "ID"}},
		{"negative gap", gzipped("16777216,255,US\n-241,0,ID\n0,239,US\n"), map[string]string{"1.0.0.14": "US", "1.0.0.15": "ID", "1.0.0.16": "US"}},
		{"unusable country", gzipped("16777216,255,US\n0,255,?\n0,255,ID\n\n"), map[string]string{"1.0.0.9": "US", "1.0.1.9": "", "1.0.2.9": "ID"}},
	} {
		table, err := parseCountryTable(c.file)
		if err != nil {
			t.Errorf("%s: %v", c.title, err)
			continue
		}
		for ip, want := range c.want {
			if got := table.country(net.ParseIP(ip)); got != want {
				t.Errorf("%s: %s is %q instead of %q", c.title, ip, got, want)
			}
		}
	}
	for _, damaged := range []string{"16777216,255,US\nx,1,ID\n", "16777216,255,US\n5,ID\n", "-1,5,ID\n", "4294967295,1,ID\n", "9223372036854775807,1,ID\n", "1,-5,ID\n", ""} {
		if _, err := parseCountryTable(gzipped(damaged)); err == nil {
			t.Errorf("accepted: %q", damaged)
		}
	}
}

// Taken from the list itself, not from what this program made of it.
func TestShippedCountryList6(t *testing.T) {
	content, err := os.ReadFile("../../local/console/data/ip-country-ipv6.csv.gz")
	if os.IsNotExist(err) {
		t.Skip("the Console is not next to the engine")
	}
	table, err := parseCountryTable6(content)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(table.six); n < 200000 {
		t.Errorf("only %d ranges", n)
	}
	for i := 1; i < len(table.six); i++ {
		if !table.six[i-1].end.less(table.six[i].start) || table.six[i].end.less(table.six[i].start) {
			t.Fatalf("not in order: %+v, %+v", table.six[i-1], table.six[i])
		}
	}
	for ip, want := range map[string]string{
		"2001:448a::1": "ID", "2404:c0::1": "ID", "2406:3000::1": "SG", "2001:4860:4860::8888": "US",
		"2001:200::": "JP", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff": "",
		"2001:470:24:94d::7a:ffff": "JP", "2001:470:24:94d::7b:0": "CN", "2001:470:24:94d::7b:ffff": "CN", "2001:470:24:94d::7c:0": "JP",
		"::": "", "2001:db8::1": "", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": "", "8.8.8.8": "",
	} {
		if got := table.country(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %q instead of %q", ip, got, want)
		}
	}
}

func TestOverlappingCountries6(t *testing.T) {
	const last = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
	for _, c := range []struct {
		title, file string
		want        map[string]string
	}{
		{"small inside large", "2001:db8::/32,US\n2001:db8:5::/48,ID\n2001:db8:5::7/128,SG\n",
			map[string]string{"2001:db8:4:ffff::": "US", "2001:db8:5::": "ID", "2001:db8:5::7": "SG", "2001:db8:5::8": "ID", "2001:db8:6::": "US", "2001:db9::": ""}},
		{"order in the file does not matter", "2001:db8:5::/48,ID\n2001:db8::/32,US\n", map[string]string{"2001:db8:5::9": "ID", "2001:db8:6::": "US"}},
		{"across the middle of the number", "2001:db8::ffff:ffff:ffff:fff0-2001:db8:0:1::f ID\n", map[string]string{"2001:db8::ffff:ffff:ffff:ffff": "ID", "2001:db8:0:1::": "ID", "2001:db8:0:1::10": ""}},
		{"to the last address", "::/0,US\n" + last + "/128,ID\n", map[string]string{"::2": "US", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe": "US", last: "ID"}},
		{"both kinds in one list", "1.0.0.0/24,ID\n2001:db8::/32,US\n", map[string]string{"1.0.0.1": "ID", "::ffff:1.0.0.1": "ID", "2001:db8::1": "US", "1.0.1.1": ""}},
		{"mixed kinds in one line", "1.0.0.0-2001:db8:: ID\n1.0.0.0/24,US\n", map[string]string{"1.0.0.1": "US", "2001:db8::": ""}},
	} {
		table, err := parseCountryTable([]byte(c.file))
		if err != nil {
			t.Errorf("%s: %v", c.title, err)
			continue
		}
		for ip, want := range c.want {
			if got := table.country(net.ParseIP(ip)); got != want {
				t.Errorf("%s: %s is %q instead of %q", c.title, ip, got, want)
			}
		}
	}
	const most = "340282366920938463463374607431768211455"
	for _, damaged := range []string{"5,1,US\nx,1,ID\n", "5,ID\n", "-1,5,ID\n", "5,1,US\n-3,0,ID\n", "+5,1,ID\n", ",1,ID\n", most + "0,0,ID\n", "340282366920938463463374607431768211456,0,ID\n",
		most + ",1,ID\n", "0," + most + ",US\n0,0,ID\n", ""} {
		if _, err := parseCountryTable6(gzipped(damaged)); err == nil {
			t.Errorf("accepted: %q", damaged)
		}
	}
	if table, err := parseCountryTable6(gzipped("0," + most + ",US\n")); err != nil || table.country(net.ParseIP(last)) != "US" {
		t.Errorf("the whole range: %v", err)
	}
}

// Each kind of address has its own source: the operator's list, then the Console's.
func TestCountrySources(t *testing.T) {
	folder := t.TempDir()
	own := filepath.Join(folder, "own.txt")
	t.Setenv("GEOIP_CIDR_FILE", own)
	t.Setenv("GEOIP_DB", "")
	if err := os.Mkdir(filepath.Join(folder, "geo"), 0o755); err != nil {
		t.Fatal(err)
	}
	four, six := filepath.Join(folder, "geo", "ip-country-ipv4.csv.gz"), filepath.Join(folder, "geo", "ip-country-ipv6.csv.gz")
	at := func(ip string) net.IP { return net.ParseIP(ip) }
	c := newCountryData(filepath.Join(folder, "sites.json"))
	only := geoBlockCfg{Mode: "allow", Countries: []string{"ID"}}
	if c.loaded() || c.loaded6() || c.refusal(only, at("2001:db8::1")) != "" {
		t.Error("a rule without any country data locks visitors out")
	}
	writeFileNow(t, four, string(gzipped("16777216,255,ID\n"))) // 1.0.0.0/24
	c.refresh()
	if !c.loaded() || c.loaded6() || c.refusal(only, at("1.0.0.1")) != "" || c.refusal(only, at("2001:db8::1")) != "the country of the address is unknown" {
		t.Error("without the IPv6 list the country of an IPv6 address is unknown")
	}
	writeFileNow(t, six, string(gzipped("42540766411282592856903984951653826560,79228162514264337593543950335,ID\n"))) // 2001:db8::/32
	c.refresh()
	if !c.loaded6() || c.refusal(only, at("2001:db8::1")) != "" || c.country(at("2001:db8::1")) != "ID" {
		t.Error("the IPv6 list is not used")
	}
	if got := c.refusal(geoBlockCfg{Mode: "block", Countries: []string{"ID"}}, at("2001:db8::1")); got != "country ID is blocked" {
		t.Errorf("block mode: %q", got)
	}
	writeFileNow(t, six, "damaged")
	c.refresh()
	if c.country(at("2001:db8::1")) != "ID" || c.country(at("1.0.0.1")) != "ID" {
		t.Error("a damaged list replaced the one in use")
	}
	writeFileNow(t, own, "1.0.0.0/24,SG\n")
	c.refresh()
	if c.country(at("1.0.0.1")) != "SG" || c.country(at("2001:db8::1")) != "ID" {
		t.Error("an own list for IPv4 also changed IPv6")
	}
	writeFileNow(t, own, "1.0.0.0/24,SG\n2001:db8::/32,US\n")
	c.refresh()
	if c.country(at("1.0.0.1")) != "SG" || c.country(at("2001:db8::1")) != "US" {
		t.Error("the IPv6 lines of an own list are not used")
	}
	writeFileNow(t, six, string(gzipped("42540766411282592856903984951653826560,79228162514264337593543950335,ID\n")))
	if err := os.Remove(own); err != nil {
		t.Fatal(err)
	}
	c.refresh()
	if c.country(at("1.0.0.1")) != "ID" || c.country(at("2001:db8::1")) != "ID" {
		t.Error("an own list that is taken away stays in use")
	}
	for _, ip := range []string{"fd00::1", "fe80::1", "::1", "ff02::1"} {
		if c.country(at(ip)) != "" || c.refusal(geoBlockCfg{Mode: "allow", Countries: []string{"ID"}, Unknown: "block"}, at(ip)) != "" {
			t.Errorf("%s: a private address is refused or has a country", ip)
		}
	}
}
