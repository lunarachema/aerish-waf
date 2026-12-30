package main

// Routes as the Console writes them: a path of a site that has servers of its own, with a
// sign-in or an address list in front of it.

import (
	"net/http"
	"strings"
	"testing"
)

const annaSignsIn = "Basic YW5hOm15UGFzc3dvcmQ=" // ana, authSHA

func loginRoute(match, path string) siteRoute {
	return siteRoute{Match: match, Path: path, Auth: &routeAuth{Basic: authUsers("r", "ana", authSHA)}}
}

// A route without servers has those of the site, once and with one state for both.
func TestRouteUsesTheServersOfTheSite(t *testing.T) {
	app, other := testOrigin(t, echoHeaders), testOrigin(t, answer("other"))
	cookie := &stickyCfg{Mode: "cookie"}
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{app}, OriginOptions: originOptions{HostHeader: "site"}, Routes: []siteRoute{
		loginRoute("prefix", "/admin"),
		{Path: "/api", Origins: []origin{other}},
		{Path: "/old", ReplacePrefix: text("/new")},
		{Path: "/shop", Sticky: cookie},
		{Path: "/set", ResponseHeaders: &headerChanges{Set: []headerValue{{Name: "X-Route", Value: "set"}}}},
	}})
	if status := lab.get("a.test", "/admin"); status != http.StatusUnauthorized {
		t.Errorf("/admin without a password: %d", status)
	}
	for path, want := range map[string]string{"/admin/x": "/admin/x", "/old/x": "/new/x", "/shop/x": "/shop/x", "/set": "/set", "/": "/"} {
		status, body, h := lab.do("GET", "a.test", path, nil, "Authorization", annaSignsIn)
		if status != 200 || seenHeaders(t, body).Get("Url") != want {
			t.Errorf("%s: %d %.80s", path, status, body)
		}
		if got := h.Get("X-Route"); got != "" != (path == "/set") {
			t.Errorf("%s: X-Route is %q", path, got)
		}
		if got := strings.Contains(h.Get("Set-Cookie"), stickyCookie); got != (path == "/shop/x") {
			t.Errorf("%s: cookie of the server: %v", path, got)
		}
	}
	if _, body, _ := lab.do("GET", "a.test", "/api", nil); body != "other" {
		t.Errorf("/api: %s", body)
	}
	// The site, /api and /shop: /admin, /old and /set share the pool of the site.
	if n := len(lab.e.originHealth()); n != 3 {
		t.Errorf("%d origins are watched: %+v", n, lab.e.originHealth())
	}
}

// Without origins at the site a route without any stays closed (a Service without pods).
func TestRouteWithoutAnyServer(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{{Path: "/"}}})
	if status := lab.get("a.test", "/"); status != http.StatusServiceUnavailable {
		t.Errorf("%d", status)
	}
}

// No spelling of a path gets around its sign-in or its address list.
func TestNoWayAroundTheSignIn(t *testing.T) {
	app := []origin{testOrigin(t, echoHeaders)}
	for _, match := range []string{"prefix", "exact", "regex"} {
		office := siteRoute{Match: match, Path: "/office", AllowIPs: []string{"192.0.2.0/24"}}
		lab := startOriginLab(t, site{Domain: "a.test", Origins: app, Routes: []siteRoute{loginRoute(match, "/admin"), office}})
		for _, path := range []string{
			"/admin", "/ADMIN", "/Admin", "/%61dmin", "/%41dmin", "/%2561dmin", "//admin", "/./admin", "/x/../admin", "/x/%2e%2e/admin", "/%2e/admin", "/x/..;/admin",
			"/%2fadmin", `/%5cadmin`, "/admin/", "/ADMIN/", "/admin//", "/admin;x=1", "/admin%00", "/admin%20", "/admin.", "/;/admin",
			"/index.php/admin", "/INDEX.php/Admin", "/index.php//admin", "/index.php;/admin", "/x/../index.php/admin", "/index.php/x/../admin", "/admin/index.php",
		} {
			for _, name := range []string{"/admin", "/office"} {
				spelled := strings.NewReplacer("admin", name[1:], "ADMIN", strings.ToUpper(name[1:]), "%61dmin", "%6fffice", "%2561dmin", "%256fffice", "%41dmin", "%4fffice", "Admin", "Office").Replace(path)
				if name == "/admin" {
					spelled = path
				}
				if status, body, _ := lab.do("GET", "a.test", spelled, nil); status == 200 {
					t.Errorf("%s %s: %s reaches the application: %.60s", match, name, spelled, body)
				}
			}
		}
		// What is another page stays open, and the page itself opens with the password.
		for _, path := range []string{"/", "/administrator", "/x/admin", "/admi", "/index.php", "/index.php/x", "/myindex.php/x"} {
			if status := lab.get("a.test", path); status != 200 && !(match == "regex" && path == "/administrator") {
				t.Errorf("%s: %s is refused: %d", match, path, status)
			}
		}
		if status := lab.get("a.test", "/admin", "Authorization", annaSignsIn); status != 200 {
			t.Errorf("%s: with the password: %d", match, status)
		}
	}
}

// The whole site behind a sign-in, with one open path.
func TestSignInForTheWholeSite(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, echoHeaders)}, Routes: []siteRoute{{Match: "exact", Path: "/health"}, loginRoute("prefix", "/")}})
	for path, want := range map[string]int{"/": 401, "/x": 401, "/HEALTH": 401, "/health/x": 401, "/health/": 401, "/health": 200, "/healthy": 401, "//": 401, "/index.php": 401} {
		if status := lab.get("a.test", path); status != want {
			t.Errorf("%s: %d, want %d", path, status, want)
		}
	}
}

// Who writes a path in two spellings wants two things; an open path inside a closed one stays open.
func TestSpellingsThatTheOwnerTellsApart(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, echoHeaders)}, Routes: []siteRoute{
		{Path: "/admin/public"}, loginRoute("prefix", "/admin"), {Path: "/Admin"}, loginRoute("exact", "/one"), {Match: "exact", Path: "/one/"},
	}})
	for path, want := range map[string]int{"/admin": 401, "/Admin": 200, "/ADMIN": 403, "/admin/public": 200, "/ADMIN/Public": 200, "/one": 401, "/one/": 200, "/ONE": 403} {
		if status := lab.get("a.test", path); status != want {
			t.Errorf("%s: %d, want %d", path, status, want)
		}
	}
}

// Nobody can sign in: the route is closed, the rest of the site stays open.
func TestSignInWithoutUsersIsClosed(t *testing.T) {
	broken := &routeAuth{External: &externalAuth{URL: ""}}
	for name, auth := range map[string]*routeAuth{"no users": {Basic: authUsers("r")}, "no hash": {Basic: authUsers("r", "ana", "")}, "nothing": {}, "no address": broken} {
		lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, echoHeaders)}, Routes: []siteRoute{{Path: "/admin", Auth: auth}}})
		if status := lab.get("a.test", "/admin", "Authorization", annaSignsIn); status != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", name, status)
		}
		if status := lab.get("a.test", "/"); status != 200 {
			t.Errorf("%s: the start page: %d", name, status)
		}
	}
}
