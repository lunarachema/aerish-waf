package main

import (
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestAICrawlerNames(t *testing.T) {
	for agent, want := range map[string]string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.4; +https://openai.com/gptbot":                                               "gptbot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":                                              "claudebot",
		"CCBot/2.0 (https://commoncrawl.org/faq/)":                                                                                                             "ccbot",
		"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)":                                                            "meta-externalagent",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amazonbot/0.1) Chrome/119.0.6045.214 Safari/537.36":                                    "amazonbot",
		"Mozilla/5.0 (compatible) AI2Bot (+https://www.allenai.org/crawler)":                                                                                   "ai2bot",
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)": "bytespider",
		"cohere-training-data-crawler":   "cohere-training-data-crawler",
		"omgili/0.5 +https://omgili.com": "omgili",
		"omgilibot/0.4":                  "omgilibot",
		"Mozilla/5.0 (compatible; SBIntuitionsBot/0.1; +https://www.sbintuitions.co.jp/bot/)": "sbintuitionsbot",
		"gptbot":                   "gptbot",
		"GPTBotany/1.0 GPTBot/1.4": "gptbot",

		// Somebody asked for the page, or it is for a search.
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot":               "",
		"Mozilla/5.0 (Macintosh) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.4; +https://openai.com/searchbot":    "",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)":             "",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +searchbot@anthropic.com)":          "",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)": "",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amzn-User/0.1) Chrome/119.0 Safari/537.36":                "",
		"meta-externalfetcher/1.1": "",
		"facebookexternalhit/1.1":  "",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                               "",
		"Mozilla/5.0 (Macintosh) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)": "",

		// Words that only look like it.
		"Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 GPTBotany/2.0":            "",
		"Mozilla/5.0 (X11; Linux) MyGPTBot/1.0":                               "",
		"block-gptbot-checker/1.0":                                            "",
		"Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 (see example.org/gptbot)": "",
		browserAgent: "",
		"":           "",
	} {
		if got := aiCrawlerIn(agent); got != want {
			t.Errorf("%q: %q, want %q", agent, got, want)
		}
	}
	for _, name := range aiCrawlers {
		if name != strings.ToLower(name) || aiCrawlerIn("x "+name+"/1.0") != name {
			t.Errorf("%q is not found", name)
		}
	}
}

func TestAITrainingSetting(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	t.Setenv("HTTP_TRUSTED_PROXIES", "127.0.0.1")
	o := []origin{testOrigin(t, answer("the site"))}
	lab := startOriginLab(t,
		site{Domain: "a.test", Origins: o, BotBlock: botBlockCfg{AITraining: true}, AccessRules: accessRules{TrustedIPs: []string{"198.51.100.7"}}},
		site{Domain: "off.test", Origins: o, BotBlock: botBlockCfg{Enabled: true}})
	settings := &engineSettings{}
	settings.AutoBan.Enabled, settings.AutoBan.Blocks = true, 1
	lab.e.settings.cur.Store(settings)
	const crawler = "Mozilla/5.0 (compatible; GPTBot/1.4; +https://openai.com/gptbot)"
	get := func(host, path, ip, agent string) (int, string, http.Header) {
		return lab.do("GET", host, path, nil, "User-Agent", agent, "X-Forwarded-For", ip, "Accept", "text/html")
	}
	for range 5 {
		s, body, h := get("a.test", "/artikel?x=geheim", "203.0.113.5", crawler)
		if s != 403 || len(body) > 200 || !strings.Contains(body, "melatih AI") || !strings.Contains(body, "training AI") || h.Get("Cache-Control") != "no-store" || h.Get("X-Aerish-Request-Id") == "" {
			t.Fatalf("%d %v %q", s, h, body)
		}
	}
	if s, _, _ := get("a.test", "/", "203.0.113.5", browserAgent); s != 200 {
		t.Errorf("a browser on the same address: %d, so the crawler was banned", s)
	}
	for _, c := range []struct {
		host, path, ip, agent string
		want                  int
	}{
		{"a.test", "/robots.txt", "203.0.113.6", crawler, 200},
		{"a.test", "/robots.txt/../artikel", "203.0.113.6", crawler, 403},
		{"a.test", "/robots.txt;/artikel", "203.0.113.6", crawler, 403},
		{"a.test", "/artikel", "198.51.100.7", crawler, 200},
		{"a.test", "/artikel", "203.0.113.6", "ChatGPT-User/1.0", 200},
		{"a.test", "/artikel", "203.0.113.6", "sqlmap/1.8", 200}, // bot_block is off
		{"off.test", "/artikel", "203.0.113.6", crawler, 200},
	} {
		if s, _, _ := get(c.host, c.path, c.ip, c.agent); s != c.want {
			t.Errorf("%s%s from %s as %s: %d, want %d", c.host, c.path, c.ip, c.agent, s, c.want)
		}
	}
	rows := readAuditRows(t, filepath.Join(logs, "blocked-"+time.Now().UTC().Format(logDayLayout)+".jsonl"))
	if len(rows) != 7 || rows[0].Threat != "ai_crawler" || !strings.Contains(rows[0].Detail, "gptbot") || strings.Contains(rows[0].Detail, "geheim") {
		t.Errorf("%d events, %+v", len(rows), rows)
	}
}

func FuzzAICrawlerIn(f *testing.F) {
	f.Add("Mozilla/5.0 (compatible; GPTBot/1.4; +https://openai.com/gptbot)")
	f.Add("gptbotgptbot,ccbot")
	f.Add("GPTBotany \"omgilibot'")
	names := make([]string, len(aiCrawlers))
	for i, name := range aiCrawlers {
		names[i] = regexp.QuoteMeta(name)
	}
	alone := regexp.MustCompile(`(?:^|[ ;,(+\["'\t])(?:` + strings.Join(names, "|") + `)(?:$|[ ;,)/\]"'\t])`)
	f.Fuzz(func(t *testing.T, agent string) {
		if got, want := aiCrawlerIn(agent), alone.MatchString(strings.ToLower(agent)); (got != "") != want {
			t.Errorf("%q: %q, want one: %v", agent, got, want)
		}
	})
}
