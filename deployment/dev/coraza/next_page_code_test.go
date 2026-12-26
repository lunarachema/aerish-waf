package main

import (
	"encoding/base64"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// Codes that were refused before nextPageCodeExclusion: the first line and most of the second by
// 10134, two by 10110, 10130 and 942100, and the third line by 10135.
var refusedPageCodes = []string{
	"n3tgr", "1ntge", "1ntg3", "13tge", "ex1g4", "13tgg",
	"OUCN_TBd3J0-JCeo", "5--BNL2cz4FRYgk3", "QIQRbSoEImMgbuyN", "wc18KHXSQectDWQq", "7--CFN-yG869gHF_", "JzNAiOpxzvElQrGb", "GigFenFyIycqJ7h9",
	"bdf9LNBHflAMPD9g", "PCFc5J9gHwckAk8q", "apk8JbgZZWBMVALY",
}

const pageWithCode = "/admin/cart?_rsc="

func TestNextPageCodesPass(t *testing.T) {
	codes := append([]string{"0"}, refusedPageCodes...)
	rnd := rand.New(rand.NewSource(1))
	for range 100 {
		code := make([]byte, 12)
		rnd.Read(code)
		codes = append(codes, base64.RawURLEncoding.EncodeToString(code))
	}
	for _, policy := range []string{"basic", "standard", "strict"} {
		for _, code := range codes {
			for _, target := range []string{pageWithCode + code, "/admin/siswa?page=2&_rsc=" + code} {
				if h := probeHeaders(t, policy, target, nil); h.block || len(h.rules) > 0 {
					t.Errorf("%s %s: blocked %v, rules %v", policy, target, h.block, h.rules)
				}
			}
		}
	}
}

// What is no code, or not the only one, is checked like every other argument.
func TestAttacksInPageCodeStayBlocked(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	sql := base64.StdEncoding.EncodeToString([]byte(`' OR '1'='1'-- -`))
	script := base64.StdEncoding.EncodeToString([]byte(`<script>alert(1)</script>`))
	for _, policy := range []string{"basic", "standard", "strict"} {
		waf := cachedTestWAF(t, site{Policy: policy, Domain: crsTestHost, Mode: "block"})
		for _, p := range []crsProbe{
			{method: http.MethodGet, target: pageWithCode + "1%27%20OR%20%271%27=%271"},
			{method: http.MethodGet, target: pageWithCode + "%27or%201=1--%20-"},
			{method: http.MethodGet, target: pageWithCode + "1%20UNION%20SELECT%20password%20FROM%20users"},
			{method: http.MethodGet, target: pageWithCode + "%3Csvg/onload=alert(1)%3E"},
			{method: http.MethodGet, target: pageWithCode + "n3tgr%0A%27%20OR%20%271%27=%271"},
			{method: http.MethodGet, target: pageWithCode + "n3tgr%00%27%20OR%20%271%27=%271"},
			{method: http.MethodGet, target: pageWithCode + sql},
			{method: http.MethodGet, target: pageWithCode + script},
			// Without the "=" at the end only the length tells them from a code.
			{method: http.MethodGet, target: pageWithCode + strings.TrimRight(sql, "=")},
			{method: http.MethodGet, target: pageWithCode + strings.TrimRight(script, "=")},
			{method: http.MethodGet, target: pageWithCode + "1%20OR%201=1"},
			{method: http.MethodGet, target: pageWithCode + "1--"},
			{method: http.MethodGet, target: pageWithCode + "../../../../etc/passwd"},
			// next to a harmless one
			{method: http.MethodGet, target: pageWithCode + "n3tgr&_rsc=%27%20OR%20%271%27=%271"},
			{method: http.MethodGet, target: pageWithCode + "%27%20OR%20%271%27=%271&_rsc=n3tgr"},
			{method: http.MethodGet, target: pageWithCode + "n3tgr&_RSC=%27%20OR%20%271%27=%271"},
			{method: http.MethodGet, target: pageWithCode + "n3tgr&%5frsc=%27%20OR%20%271%27=%271"},
			{method: http.MethodPost, target: pageWithCode + "n3tgr", contentType: form, body: "_rsc=%27%20OR%20%271%27=%271"},
			{method: http.MethodPost, target: pageWithCode + "n3tgr", contentType: "application/json", body: `{"_rsc":"' OR '1'='1"}`},
			// in other places of the same request
			{method: http.MethodGet, target: pageWithCode + "n3tgr&q=%27%20OR%20%271%27=%271"},
			{method: http.MethodGet, target: pageWithCode + "n3tgr&q=" + sql},
			{method: http.MethodGet, target: pageWithCode + "n3tgr&_rsc%27%20OR%20%271%27=%271"},
			{method: http.MethodPost, target: pageWithCode + "n3tgr", contentType: form, body: "nama=%3Cscript%3Ealert(1)%3C/script%3E"},
			{method: http.MethodGet, target: "/%27%20OR%20%271%27=%271?_rsc=n3tgr"},
		} {
			req := httptest.NewRequest(p.method, "https://"+crsTestHost+p.target, strings.NewReader(p.body))
			req.Header.Set("User-Agent", browser)
			req.Header.Set("Accept", "*/*")
			if p.body != "" {
				req.Header.Set("Content-Type", p.contentType)
				req.Header.Set("Content-Length", strconv.Itoa(len(p.body)))
			}
			if res := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "page-code"); !res.Blocked {
				t.Errorf("%s: %s %s %s passed", policy, p.method, p.target, p.body)
			}
		}
	}
}
