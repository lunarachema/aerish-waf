package main

// Crawlers that collect pages to train AI models (bot_block.ai_training).
//
// Only the name in the User-Agent counts. That stops the operators who say who they are; one
// who calls himself a browser is not found this way. Agents that fetch a page because a person
// asked for it, or for a search that links to the site, are not in the list: ChatGPT-User,
// OAI-SearchBot, Claude-User, Claude-SearchBot, PerplexityBot, meta-externalfetcher, Amzn-User,
// Googlebot, Applebot. Google-Extended and Applebot-Extended are no User-Agents but names for
// robots.txt, so nobody can refuse them here. /robots.txt itself is always answered: it is
// where a crawler learns that it is not wanted.

import (
	"net/http"
	"strings"
)

// aiCrawlers in lower case. What the operator says about it, as of December 2026:
var aiCrawlers = []string{
	"gptbot",              // OpenAI, for training foundation models: developers.openai.com/docs/gptbot
	"claudebot",           // Anthropic, for training: support.claude.com, article 8896518
	"ccbot",               // Common Crawl, an open archive of the web that most training data starts from: commoncrawl.org/ccbot
	"meta-externalagent",  // Meta, for training foundation models: developers.facebook.com/docs/sharing/webmasters/web-crawlers
	"amazonbot",           // Amazon, "may be used to train" its models: developer.amazon.com/amazonbot
	"ai2bot",              // Allen Institute for AI, for training open language models: allenai.org/crawler
	"sbintuitionsbot",     // SB Intuitions, for developing AI: www.sbintuitions.co.jp/bot
	"webzio-extended",     // Webz.io, marks what may be sold for training: webz.io/bot.html
	"omgili", "omgilibot", // the older names of the same crawler, for the data that Webz.io sells
	"bytespider",                   // ByteDance. It says nothing in public that we could find; the press reports training
	"cohere-training-data-crawler", // Cohere says it runs no such crawler (docs.cohere.com/docs/cohere-web-crawlers), the name says what it is
}

// aiCrawlerIn returns the name of such a crawler in a User-Agent, "" when there is none. The
// name must stand alone, as in "compatible; GPTBot/1.4;": not in another word or an address.
func aiCrawlerIn(agent string) string {
	agent = strings.ToLower(agent)
	for _, name := range aiCrawlers {
		for from := 0; ; {
			i := strings.Index(agent[from:], name)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(name)
			if (start == 0 || strings.IndexByte(` ;,(+["'`+"\t", agent[start-1]) >= 0) && (end == len(agent) || strings.IndexByte(` ;,)/]"'`+"\t", agent[end]) >= 0) {
				return name
			}
			from = end
		}
	}
	return ""
}

// aiCrawlerRefusal returns nil for everybody else.
func aiCrawlerRefusal(r *http.Request, agent string) *refusal {
	name := aiCrawlerIn(agent)
	if name == "" {
		return nil
	}
	if path, clear := unambiguousPath(r); clear && path == "/robots.txt" {
		return nil
	}
	return refuse("ai_crawler", "user agent of the crawler "+name)
}

// writeCrawlerRefusal is short: no person sees it, and a crawler comes for many pages.
func writeCrawlerRefusal(w http.ResponseWriter, r *http.Request) {
	const text = "Situs ini tidak mengizinkan halamannya diambil untuk melatih AI. / This site does not allow its pages to be collected for training AI.\n"
	h := w.Header()
	if q := reqFrom(r.Context()); q != nil {
		q.ownPage = true
		h.Set("X-Aerish-Request-Id", q.id)
	}
	h.Set("X-Aerish-WAF", "blocked")
	h.Set("Cache-Control", "no-store")
	sendPage(w, r, http.StatusForbidden, "text/plain; charset=utf-8", text)
}
