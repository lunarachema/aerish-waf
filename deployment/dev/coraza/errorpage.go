package main

// The pages visitors see when the WAF answers instead of the site: blocked, too many
// requests, unknown name, origin down. Indonesian or English, readable on a phone, no
// external files, usable without JavaScript. Programs get JSON.
//
// A page never says which rule was hit: that would help an attacker to get around it. The
// reference number is what the owner looks up in the Console.

import (
	"html"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type pageText struct {
	title   string
	message string
	advice  string
}

type pageKind struct {
	code   string // "error" in the JSON answer
	id, en pageText
}

var (
	adviceContactID = "Jika Anda yakin permintaan ini wajar, hubungi pengelola situs dan sebutkan nomor referensi di bawah."
	adviceContactEN = "If you think this request was normal, contact the site owner and mention the reference number below."
	adviceWaitID    = "Coba lagi dalam beberapa menit. Jika masih terjadi, hubungi pengelola situs dan sebutkan nomor referensi di bawah."
	adviceWaitEN    = "Try again in a few minutes. If it still happens, contact the site owner and mention the reference number below."
)

var pageKinds = map[int]pageKind{
	http.StatusBadRequest: {"bad_request",
		pageText{"Permintaan tidak lengkap", "Server tidak dapat membaca permintaan ini.", "Muat ulang halaman sebelumnya, lalu coba lagi."},
		pageText{"Incomplete request", "The server could not read this request.", "Reload the previous page and try again."}},
	http.StatusUnauthorized: signInNeeded,
	http.StatusForbidden: {"blocked",
		pageText{"Permintaan ditolak", "Sistem keamanan situs ini menolak permintaan Anda.", adviceContactID},
		pageText{"Request blocked", "The security system of this site refused your request.", adviceContactEN}},
	http.StatusNotFound: {"unknown_host",
		pageText{"Situs tidak ditemukan", "Tidak ada situs dengan nama ini di server ini.", "Periksa kembali alamat yang Anda tulis."},
		pageText{"Site not found", "There is no site with this name on this server.", "Check the address you entered."}},
	http.StatusRequestTimeout: {"timeout",
		pageText{"Waktu habis", "Pengiriman berhenti sebelum permintaan selesai.", "Periksa sambungan internet Anda, lalu kirim lagi."},
		pageText{"Request timed out", "The upload stopped before the request was complete.", "Check your internet connection and send it again."}},
	http.StatusRequestEntityTooLarge: {"too_large",
		pageText{"Berkas terlalu besar", "Data yang Anda kirim melebihi batas situs ini.", "Perkecil berkas, lalu kirim lagi."},
		pageText{"File too large", "What you sent is larger than this site accepts.", "Make the file smaller and send it again."}},
	http.StatusMisdirectedRequest: {"wrong_connection",
		pageText{"Sambungan perlu diulang", "Sambungan ini dibuat untuk situs lain.", "Tutup browser, buka lagi, lalu coba sekali lagi."},
		pageText{"Connection must be renewed", "This connection was made for another site.", "Close the browser, open it again and try once more."}},
	http.StatusTooManyRequests: {"rate_limited",
		pageText{"Terlalu banyak permintaan", "Anda mengirim terlalu banyak permintaan dalam waktu singkat.", "Tunggu sebentar, lalu coba lagi."},
		pageText{"Too many requests", "You sent too many requests in a short time.", "Wait a moment and try again."}},
	http.StatusInternalServerError: {"internal_error",
		pageText{"Terjadi kesalahan", "Permintaan Anda tidak dapat diproses.", adviceWaitID},
		pageText{"Something went wrong", "Your request could not be processed.", adviceWaitEN}},
	http.StatusBadGateway: {"origin_unavailable",
		pageText{"Situs sedang tidak tersedia", "Server situs ini tidak dapat dihubungi.", adviceWaitID},
		pageText{"Site unavailable", "The server of this site cannot be reached.", adviceWaitEN}},
	http.StatusServiceUnavailable: {"unavailable",
		pageText{"Situs sedang tidak tersedia", "Situs ini belum dapat melayani permintaan Anda.", adviceWaitID},
		pageText{"Site unavailable", "This site cannot serve your request right now.", adviceWaitEN}},
	http.StatusGatewayTimeout: {"origin_timeout",
		pageText{"Situs terlalu lama menjawab", "Server situs ini tidak menjawab tepat waktu.", adviceWaitID},
		pageText{"The site takes too long", "The server of this site did not answer in time.", adviceWaitEN}},
}

// writeBlock answers a request that a protection layer refused.
func writeBlock(w http.ResponseWriter, r *http.Request, status int) {
	verdict := "blocked"
	if status == http.StatusTooManyRequests {
		verdict = "rate-limited"
		if w.Header().Get("Retry-After") == "" {
			w.Header().Set("Retry-After", "1")
		}
	}
	w.Header().Set("X-Aerish-WAF", verdict)
	writePage(w, r, status)
}

// writeGatewayError answers for an origin that failed (502, 503, 504) or a request the
// WAF could not read (400, 408, 413). Programs learn from the first ones when to come back.
func writeGatewayError(w http.ResponseWriter, r *http.Request, status int) {
	if status >= http.StatusBadGateway && status <= http.StatusGatewayTimeout && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "5")
	}
	writePage(w, r, status)
}

// writeUnknownHost answers for a name that belongs to no site.
func writeUnknownHost(w http.ResponseWriter, r *http.Request) { writePage(w, r, http.StatusNotFound) }

var noRoute = pageKind{"not_found",
	pageText{"Halaman tidak ditemukan", "Alamat ini tidak ada di situs ini.", "Periksa kembali alamat yang Anda tulis."},
	pageText{"Page not found", "This address does not exist on this site.", "Check the address you entered."}}

// writeNoRoute answers for a path of a known site that leads to no application.
func writeNoRoute(w http.ResponseWriter, r *http.Request) {
	writePageKind(w, r, http.StatusNotFound, noRoute)
}

func writePage(w http.ResponseWriter, r *http.Request, status int) {
	kind, ok := pageKinds[status]
	if !ok {
		kind = pageKinds[http.StatusForbidden]
		if status >= 500 {
			kind = pageKinds[http.StatusInternalServerError]
		}
	}
	writePageKind(w, r, status, kind)
}

func writePageKind(w http.ResponseWriter, r *http.Request, status int, kind pageKind) {
	writePageUntil(w, r, status, kind, time.Time{})
}

// writePageUntil also says when the site will be back; a zero time says nothing.
func writePageUntil(w http.ResponseWriter, r *http.Request, status int, kind pageKind, until time.Time) {
	id, settings := "", &engineSettings{}
	if q := reqFrom(r.Context()); q != nil {
		id, q.ownPage = q.id, true
		if q.page != nil {
			settings = q.page
		}
	}
	if id == "" {
		id = newRequestID()
	}
	lang, text := "en", kind.en
	if pageLanguage(r, settings.BlockPage.Language) == "id" {
		lang, text = "id", kind.id
	}

	h := w.Header()
	h.Set("X-Aerish-Request-Id", id)
	h.Set("Cache-Control", "no-store")
	h.Add("Vary", "Accept, Accept-Language")
	h.Set("Content-Language", lang)
	for _, name := range []string{"Content-Encoding", "ETag", "Last-Modified", "Set-Cookie", "Content-Disposition"} {
		h.Del(name) // may be left over from an origin's answer that is not delivered
	}
	if wantsJSON(r) {
		answer := map[string]string{"error": kind.code, "reference": id, "message": text.message + " " + text.advice}
		if !until.IsZero() {
			answer["until"] = until.UTC().Format(time.RFC3339)
		}
		body := jsonLine(answer)
		sendPage(w, r, status, "application/json; charset=utf-8", string(body))
		return
	}
	h.Set("Content-Security-Policy", pageCSP)
	sendPage(w, r, status, "text/html; charset=utf-8", errorPageHTML(status, lang, text, id, settings, until))
}

func sendPage(w http.ResponseWriter, r *http.Request, status int, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body))
	}
}

// wantsJSON: programs cannot do anything with a page. A browser that opens a page always
// accepts text/html.
func wantsJSON(r *http.Request) bool {
	accept := strings.ToLower(strings.Join(r.Header.Values("Accept"), ","))
	if strings.Contains(accept, "text/html") {
		return false
	}
	return strings.Contains(accept, "json") ||
		strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") ||
		strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest") ||
		strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "empty")
}

// defaultLang is the language of the installation, id or en. main sets it before the first visitor.
var defaultLang = "id"

// langEnv reads it from the environment.
func langEnv() string {
	switch lang := strings.ToLower(strings.TrimSpace(env("DEFAULT_LANG", "id"))); lang {
	case "id", "en":
		return lang
	case "":
	default:
		log.Printf("[aerish-coraza] DEFAULT_LANG is %q, not id or en. id is used.", lang)
	}
	return "id"
}

// pageLanguage is the owner's choice (id or en), else the first of the two languages in
// Accept-Language. Without a preference it is that of the installation; another language gets English.
func pageLanguage(r *http.Request, setting string) string {
	if setting == "id" || setting == "en" {
		return setting
	}
	accept := strings.ToLower(r.Header.Get("Accept-Language"))
	for _, item := range strings.Split(accept, ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(item), ";")
		switch base, _, _ := strings.Cut(tag, "-"); base {
		case "id", "in", "ms", "jv", "su":
			return "id"
		case "en":
			return "en"
		}
	}
	if strings.TrimSpace(accept) == "" || accept == "*" {
		return defaultLang
	}
	return "en"
}

// pageCSP allows the inline style and script of our pages and nothing else. The pages
// contain no text from the visitor, so inline code cannot be injected.
const pageCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// pageHead starts a page: the picture, then the text until pageFoot.
func pageHead(lang, title string, status int) string {
	return "<!doctype html>\n<html lang=\"" + lang + "\"><head><meta charset=\"utf-8\">\n" +
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n" +
		"<title>" + html.EscapeString(title) + "</title>\n<style>" + pageStyle + "</style></head>\n<body><main>" + pageScene(status, lang) + "\n<div class=\"text\">\n"
}

func errorPageHTML(status int, lang string, text pageText, id string, s *engineSettings, until time.Time) string {
	labels := map[string]string{"until": "Expected back", "ref": "Reference number", "time": "Time", "contact": "Contact", "copy": "Copy", "copied": "Copied", "help": "Get help"}
	if lang == "id" {
		labels = map[string]string{"until": "Diperkirakan kembali", "ref": "Nomor referensi", "time": "Waktu", "contact": "Kontak", "copy": "Salin", "copied": "Tersalin", "help": "Dapatkan bantuan"}
	}
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(pageHead(lang, text.title, status))
	if s.BlockPage.OrgName != "" {
		b.WriteString("<p class=\"org\">" + esc(s.BlockPage.OrgName) + "</p>\n")
	}
	b.WriteString("<p class=\"code\">" + strconv.Itoa(status) + "</p>\n<h1>" + esc(text.title) + "</h1>\n<p>" + esc(text.message) + "</p>\n<p>" + esc(text.advice) + "</p>\n")
	if s.BlockPage.Note != "" {
		b.WriteString("<p>" + esc(s.BlockPage.Note) + "</p>\n")
	}
	b.WriteString("<dl>")
	if !until.IsZero() {
		// The browser knows the visitor's time zone; without JavaScript it stays UTC.
		until = until.UTC()
		b.WriteString("<dt>" + labels["until"] + "</dt><dd><time id=\"until\" datetime=\"" + until.Format(time.RFC3339) + "\">" + until.Format("2006-01-02 15:04") + " UTC</time></dd>\n" +
			"<script>try{(function(t){t.textContent=new Date(t.getAttribute('datetime')).toLocaleString('" + lang + "',{dateStyle:'long',timeStyle:'short'})})(document.getElementById('until'))}catch(e){}</script>\n")
	}
	b.WriteString("<dt>" + labels["ref"] + "</dt><dd><code id=\"ref\">" + esc(id) + "</code><button id=\"copy\" type=\"button\" hidden>" + labels["copy"] + "</button></dd>\n")
	b.WriteString("<dt>" + labels["time"] + "</dt><dd>" + time.Now().UTC().Format("2006-01-02 15:04:05") + " UTC</dd>\n")
	if s.BlockPage.Contact != "" {
		b.WriteString("<dt>" + labels["contact"] + "</dt><dd>" + esc(s.BlockPage.Contact) + "</dd>\n")
	}
	b.WriteString("</dl>\n")
	if link := s.BlockPage.SupportURL; strings.HasPrefix(link, "https://") || strings.HasPrefix(link, "http://") || strings.HasPrefix(link, "mailto:") {
		b.WriteString("<p><a href=\"" + esc(link) + "\" rel=\"noreferrer\">" + labels["help"] + "</a></p>\n")
	}
	// The button appears only where it works: the clipboard needs JavaScript and HTTPS.
	b.WriteString(pageFoot(lang) + "\n<script>(function(){var b=document.getElementById('copy');if(!navigator.clipboard)return;b.hidden=false;" +
		"b.onclick=function(){navigator.clipboard.writeText(document.getElementById('ref').textContent).then(function(){b.textContent='" + labels["copied"] + "'})}})()</script>\n</body></html>\n")
	return b.String()
}
