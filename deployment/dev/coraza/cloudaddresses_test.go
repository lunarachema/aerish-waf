package main

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var cloudExamples = []string{
	"169.254.169.254", "169.254.170.2", "::ffff:169.254.169.254", "fe80::1%eth0", "100.100.100.200", "192.0.0.192", "168.63.129.16",
	"fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "64:ff9b::a9fe:a9fe",
}

// Who may write an address could otherwise let visitors, or our own questions, get the access
// keys that a cloud hands out to its servers.
func TestCloudServicesAreNeverAsked(t *testing.T) {
	allowed := allowedOriginsFromEnv()
	for _, address := range cloudExamples {
		to := netip.AddrPortFrom(netip.MustParseAddr(address), 80).String()
		if err := allowed.refuse("tcp", to, nil); !errors.Is(err, errCloudService) {
			t.Errorf("origin %s: %v", address, err)
		}
		if err := refuseOwnMachine("tcp", to, nil); err == nil {
			t.Errorf("the sign-in service may be at %s", address)
		}
	}
	for _, address := range []string{"10.0.0.5", "172.17.0.1", "192.168.1.10", "127.0.0.1", "100.64.0.7", "::1", "fd00::5", "8.8.8.8", "2606:4700::1"} {
		if err := allowed.refuse("tcp", netip.AddrPortFrom(netip.MustParseAddr(address), 80).String(), nil); err != nil {
			t.Errorf("origin %s: %v", address, err)
		}
	}
}

func TestOriginAtACloudAddress(t *testing.T) {
	for _, routed := range []bool{false, true} {
		s := site{Domain: "a.test", Origins: []origin{{Scheme: "http", Host: "169.254.169.254", Port: "80"}}}
		if routed {
			s.Routes = []siteRoute{{Path: "/", Origins: s.Origins}}
			s.Origins = []origin{testOrigin(t, answer("ok"))}
		}
		lab := startOriginLab(t, s)
		logged := authCaptureLog(t)
		begin := time.Now()
		if status := lab.get("a.test", "/latest/meta-data/"); status != 502 {
			t.Errorf("routed %v: %d", routed, status)
		}
		if time.Since(begin) > 3*time.Second {
			t.Errorf("routed %v: it was asked first", routed)
		}
		if !strings.Contains(logged.String(), "ALLOWED_PRIVATE_ORIGINS") {
			t.Errorf("routed %v: nobody is told why: %s", routed, logged.String())
		}
	}
}

func TestAllowedPrivateOrigins(t *testing.T) {
	logged := authCaptureLog(t)
	t.Setenv("ALLOWED_PRIVATE_ORIGINS", " Metadata-Proxy.test, *.dalam.test\n169.254.10.0/24,fd00:ec2::254 169.254.0.0/99")
	a := allowedOriginsFromEnv()
	for host, want := range map[string]bool{"metadata-proxy.test": true, "METADATA-proxy.test.": true, "x.dalam.test": true, "dalam.test": false, "other.test": false, "": false} {
		if a.name(host) != want {
			t.Errorf("name %q: %v", host, !want)
		}
	}
	for address, want := range map[string]bool{"169.254.10.7:80": true, "[::ffff:169.254.10.7]:80": true, "169.254.169.254:80": false, "[fd00:ec2::254]:80": true, "[fd00:ec2::253]:80": false} {
		if got := a.refuse("tcp", address, nil) == nil; got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	if !strings.Contains(logged.String(), "169.254.0.0/99 is not an address") {
		t.Errorf("a range that is none is not named: %s", logged.String())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := originDial(time.Second)(ctx, "tcp", "169.254.10.7:9"); err == nil || errors.Is(err, errCloudService) {
		t.Errorf("an allowed address: %v", err)
	}
}
