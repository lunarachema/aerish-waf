package main

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"aerish.com/coraza-waf/crs"
)

func manyCookies(n int) string {
	pairs := make([]string, n)
	for i := range pairs {
		pairs[i] = fmt.Sprintf("c%d=v%d", i, i)
	}
	return strings.Join(pairs, "; ")
}

// 3000 cookies kept a processor busy for half a second. Browsers send at most 180.
func TestTooManyCookies(t *testing.T) {
	send := func(mode string, r *http.Request) detectResult {
		r.Header.Set("User-Agent", browser)
		return policyHandler(t, mode, "standard").inspect(okOrigin(), httptest.NewRecorder(), r, "cookies")
	}
	request := func(cookies ...string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		for _, c := range cookies {
			r.Header.Add("Cookie", c)
		}
		return r
	}
	for name, c := range map[string]struct {
		cookies []string
		refused bool
	}{
		"browser":         {[]string{manyCookies(180)}, false},
		"at the limit":    {[]string{manyCookies(mostCookies)}, false},
		"over it":         {[]string{manyCookies(mostCookies + 1)}, true},
		"in many headers": {strings.Split(manyCookies(mostCookies+1), "; "), true},
		"same name":       {[]string{strings.Repeat("a=1; ", mostCookies+1)}, true},
		"without values":  {[]string{strings.Repeat("a; ", mostCookies+1)}, true},
	} {
		if res := send("block", request(c.cookies...)); res.Blocked != c.refused || c.refused && res.RuleID != "10000038" {
			t.Errorf("%s: %+v, refused = %v", name, res, c.refused)
		}
	}
	if res := send("monitor", request(manyCookies(mostCookies+1))); res.Blocked || !res.Detected || res.RuleID != "10000038" {
		t.Errorf("monitor: %+v, want it only recorded", res)
	}
	r := httptest.NewRequest("POST", "/", strings.NewReader("nama=Budi"))
	r.Header.Set("Content-Type", formType)
	r.Header.Set("Cookie", manyCookies(mostCookies+1))
	if res := send("block", r); res.RuleID != "10000038" {
		t.Errorf("with a form: %+v", res)
	}
}

func TestTooManyCookiesOverHTTP2(t *testing.T) {
	sh := policyHandler(t, "block", "standard")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("%s instead of HTTP/2", r.Proto)
		}
		sh.inspect(okOrigin(), w, r, "h2")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	for n, want := range map[int]int{mostCookies: http.StatusOK, mostCookies + 1: http.StatusForbidden} {
		r, _ := http.NewRequest("GET", srv.URL, nil)
		r.Header.Set("User-Agent", browser)
		r.Header.Set("Cookie", manyCookies(n))
		res, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%d cookies: %d, want %d", n, res.StatusCode, want)
		}
	}
}

// curl asks before it sends a body of more than 1 MB, and CRS refused the question.
func TestExpectContinue(t *testing.T) {
	var got int64
	asked := ""
	lab := startOriginLab(t, site{Domain: "unggah.test", Mode: "block", Policy: "strict", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.Copy(io.Discard, r.Body)
		asked = r.Header.Get("Expect")
	})}})
	body := `{"nama":"` + strings.Repeat("Budi ", 1000) + `"}`
	c, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patience))
	fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: unggah.test\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\nContent-Type: application/json\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n", len(body))
	in := bufio.NewReader(c)
	if line, err := in.ReadString('\n'); err != nil || !strings.Contains(line, " 100 ") {
		t.Fatalf("%q, %v, want 100 Continue", line, err)
	}
	if _, err := in.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, body)
	res, err := http.ReadResponse(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || got != int64(len(body)) {
		t.Errorf("%d, the origin got %d of %d bytes", res.StatusCode, got, len(body))
	}
	if asked != "" {
		t.Error("the origin is asked again. One that does not answer costs a second, one that does makes a second 100")
	}
	if res := lab.get("unggah.test", "/", "X-HTTP-Method-Override", "DELETE"); res != http.StatusForbidden {
		t.Errorf("another header of the list: %d", res)
	}
}

// Our list has to follow the one of CRS.
func TestRestrictedHeadersAreThoseOfCRS(t *testing.T) {
	text, err := fs.ReadFile(crs.FS, "@owasp_crs/REQUEST-901-INITIALIZATION.conf")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(text), "setvar:'tx.restricted_headers_basic=")
	list, _, _ = strings.Cut(list, "'")
	ours := strings.Fields(restrictedHeaders + webDAVHeaders + " /expect/ /content-range/") // pieceRules
	for _, header := range overrideHeaders {                                                // otherMethodRules
		ours = append(ours, "/"+strings.ToLower(header)+"/")
	}
	theirs := strings.Fields(list)
	slices.Sort(ours)
	slices.Sort(theirs)
	if !slices.Equal(ours, theirs) {
		t.Errorf("CRS has %q, we have %q", theirs, ours)
	}
}
