package main

// The drawings of our own pages: the shield of Aerish WAF and, behind it, a teapot that
// laughs at attacks which bounce off (403) or sleeps while the application is down.
// It laughs at the attack, not at the reader: many who see the page did nothing wrong.
//
// Everything is part of the page, because pageCSP allows no other files. The pictures say
// nothing about the rule that matched, and screen readers skip them.

import "net/http"

const logoShapes = `<symbol id="logo" viewBox="0 0 40 40"><path d="M20 1.5 35.5 7v12.3c0 9.4-6.3 16.2-15.5 19.2C10.8 35.5 4.5 28.7 4.5 19.3V7Z" fill="#12807f"/><g transform="translate(8.05 5.947) scale(.0465)"><path d="M204.5 42 252 154 143 420.5H307L340 469H26.5Z" fill="#fff"/><path d="M204.5 42H307L425 320H322ZM222 341.5H432L485 469H381L349 393 200 391Z" fill="#a9ded9"/></g></symbol>`

const sceneStart = `<svg class="scene" viewBox="0 0 440 184" aria-hidden="true"><defs>` + logoShapes +
	`<pattern id="batik" width="62" height="62" patternUnits="userSpaceOnUse"><g fill="#8ea2d6" fill-opacity=".1"><ellipse cx="15.5" cy="15.5" rx="18.5" ry="10" transform="rotate(45 15.5 15.5)"/><ellipse cx="46.5" cy="15.5" rx="18.5" ry="10" transform="rotate(-45 46.5 15.5)"/><ellipse cx="15.5" cy="46.5" rx="18.5" ry="10" transform="rotate(-45 15.5 46.5)"/><ellipse cx="46.5" cy="46.5" rx="18.5" ry="10" transform="rotate(45 46.5 46.5)"/></g></pattern></defs>` +
	`<rect width="440" height="184" fill="#16233f"/><rect width="440" height="184" fill="url(#batik)"/>`

const potBody = `<g class="pot"><path d="M35 8c22-2 17-27 33-33l9 7C64-10 66 24 35 29Z" fill="#d98f45"/><ellipse rx="47" ry="41" fill="#eaa860"/><rect x="-24" y="36" width="48" height="9" rx="4.5" fill="#c77f3a"/><path d="M-31-29Q0-54 31-29Z" fill="#d98f45"/><circle cy="-46" r="6.5" fill="#c77f3a"/>`

// The left eye winks, the right one looks at the attacks.
const potLaughs = `<path d="M-17-5q8-9 16 0" fill="none" stroke="#3b2415" stroke-width="3.2" stroke-linecap="round"/><circle cx="21" cy="-7" r="8.5" fill="#fff"/><circle cx="17.5" cy="-6" r="4.2" fill="#3b2415"/><path d="M-13 7Q5 12 28 5 26 26 9 27-9 27-13 7Z" fill="#5a2b17"/><g class="tongue"><path d="M0 17h18v20a9 9 0 0 1-18 0Z" fill="#f0776a"/><path d="M9 19v14" fill="none" stroke="#c9493f" stroke-width="1.8" stroke-linecap="round"/></g><g fill="#f0776a" fill-opacity=".45"><circle cx="-20" cy="6" r="5"/><circle cx="33" cy="5" r="5"/></g></g>`

const potSleeps = `<path d="M-17-6q8 8 16 0M13-6q8 8 16 0" fill="none" stroke="#3b2415" stroke-width="3.2" stroke-linecap="round"/><ellipse cx="7" cy="14" rx="5" ry="4" fill="#5a2b17"/></g>`

const (
	shieldMiddle = `<use href="#logo" x="155" y="27" width="130" height="130"/></svg>`
	shieldLeft   = `<use href="#logo" class="shield" x="95" y="27" width="130" height="130"/><g fill="#eaa860" stroke="#c77f3a" stroke-width="1.5"><rect x="201" y="104" width="17" height="9" rx="4.5"/><rect x="199" y="114" width="17" height="9" rx="4.5"/><rect x="195" y="124" width="17" height="9" rx="4.5"/></g>`
)

// pageScene returns the picture above the text.
func pageScene(status int, lang string) string {
	pot := `<g transform="translate(252 104)">` + potBody
	switch status {
	case http.StatusForbidden:
		says := "Ha, missed me!"
		if lang == "id" {
			says = "Wlee, nggak kena!"
		}
		return sceneStart + `<g class="steam" fill="none" stroke="#a9ded9" stroke-width="2.5" stroke-linecap="round" opacity=".7"><path d="M325 73q-5-6 0-11t0-11M335 74q-5-6 0-11t0-11"/></g>` + pot + potLaughs + `</g>` + shieldLeft +
			`<g fill="#f0776a"><g transform="translate(62 52)"><path class="hit" d="M0-9 9 0 0 9-9 0Z"/></g><g transform="translate(34 98)"><path class="hit b" d="M0-9 9 0 0 9-9 0Z"/></g><g transform="translate(72 140)"><path class="hit c" d="M0-9 9 0 0 9-9 0Z"/></g></g>` +
			`<path d="M303 12h122a9 9 0 0 1 9 9v16a9 9 0 0 1-9 9H312l-16 13 4-14a9 9 0 0 1-6-8V21a9 9 0 0 1 9-9Z" fill="#fff"/><text x="364" y="34" text-anchor="middle" fill="#16233f" font-family="system-ui,sans-serif" font-size="13" font-weight="700">` + says + `</text></svg>`
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return sceneStart + pot + potSleeps + `</g>` + shieldLeft +
			`<g class="zzz" fill="#a9ded9" font-family="system-ui,sans-serif" font-weight="700"><text x="312" y="62" font-size="17">z</text><text x="330" y="44" font-size="22">z</text><text x="352" y="28" font-size="28">z</text></g></svg>`
	}
	return sceneStart + shieldMiddle
}

// pageFoot closes a page: who refused, in words and with the logo.
func pageFoot(lang string) string {
	by := "Protected by"
	if lang == "id" {
		by = "Dilindungi"
	}
	return `</div><footer><svg width="22" height="22" aria-hidden="true"><use href="#logo"/></svg><span>` + by + ` <b>Aerish WAF</b></span></footer></main>`
}

// pageStyle is shared with the browser check (challenge.go).
const pageStyle = `:root{color-scheme:light dark;--bg:#eef3f4;--card:#fff;--text:#17212b;--soft:#51606f;--line:#d9e0e6;--accent:#0e6f6e;--chip:#e3f2f1}
@media(prefers-color-scheme:dark){:root{--bg:#0d141c;--card:#18212b;--text:#e8eef4;--soft:#a3b1bf;--line:#2c3947;--accent:#74d2ca;--chip:#173a3d}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{width:100%;max-width:520px;background:var(--card);border:1px solid var(--line);border-radius:16px;overflow:hidden;box-shadow:0 18px 40px -24px rgba(22,35,63,.45)}
.scene{display:block;width:100%;height:auto}
.text{padding:24px 28px 8px}
.org{margin:0 0 10px;color:var(--soft);font-size:14px}
.code{display:inline-block;margin:0 0 10px;padding:2px 10px;border-radius:99px;background:var(--chip);color:var(--accent);font-size:13px;font-weight:700}
h1{margin:0 0 10px;font-size:26px;line-height:1.2}
p{margin:0 0 12px}
a{color:var(--accent)}
dl{margin:20px 0 0;padding-top:16px;border-top:1px solid var(--line);font-size:14px}
dt{color:var(--soft)}
dd{margin:0 0 10px;overflow-wrap:anywhere}
code{font:15px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
button{margin-left:8px;padding:4px 10px;border:1px solid var(--line);border-radius:6px;background:transparent;color:var(--accent);font:inherit;font-size:13px;cursor:pointer}
button[hidden]{display:none}
footer{display:flex;align-items:center;gap:8px;padding:12px 28px;border-top:1px solid var(--line);color:var(--soft);font-size:13px}
footer b{color:var(--text)}
@media(prefers-reduced-motion:no-preference){
.pot{animation:bob 1.2s ease-in-out infinite alternate}
.tongue{transform-origin:9px 17px;animation:lick .3s ease-in-out infinite alternate}
.steam{animation:steam 1.8s ease-in-out infinite}
.zzz text{animation:steam 3s ease-in-out infinite}
.zzz text+text{animation-delay:.4s}.zzz text+text+text{animation-delay:.8s}
.hit{animation:hit 2.7s linear infinite}.b{animation-name:hitb;animation-delay:-.9s}.c{animation-delay:-1.8s}
.shield{transform-origin:160px 92px;animation:push .9s ease-out infinite}
}
@keyframes bob{from{transform:rotate(-3deg)}to{transform:rotate(4deg) translateY(-3px)}}
@keyframes lick{from{transform:scaleY(.8)}to{transform:scaleY(1.15)}}
@keyframes steam{0%{opacity:0;transform:translateY(6px)}50%{opacity:.8}100%{opacity:0;transform:translateY(-6px)}}
@keyframes hit{0%{transform:translateX(-80px)}40%{transform:translateX(42px)}70%{opacity:1;transform:translate(-8px,14px) rotate(-160deg)}90%,100%{opacity:0;transform:translate(-34px,50px) rotate(-300deg)}}
@keyframes hitb{0%{transform:translateX(-60px)}40%{transform:translateX(66px)}70%{opacity:1;transform:translate(12px,14px) rotate(-160deg)}90%,100%{opacity:0;transform:translate(-16px,50px) rotate(-300deg)}}
@keyframes push{0%,20%{transform:none}30%{transform:translateX(3px)}100%{transform:none}}`
