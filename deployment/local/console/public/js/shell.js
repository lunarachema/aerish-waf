// Behaviour of the frame around every page: menus, theme, language, engine status.
import { $, api, fill, h, icon, lang, notice, poll, t, tServer } from './ui.js';

// ---- Theme: follow the device, light, dark ---------------------------------
const root = document.documentElement;
const themeBtn = $('#theme');
const media = matchMedia('(prefers-color-scheme: dark)');
const THEMES = { system: ['display', t('Theme: follow device')], light: ['sun', t('Theme: light')], dark: ['moon', t('Theme: dark')] };
function applyTheme(choice, save) {
  const c = THEMES[choice] ? choice : 'system';
  root.dataset.themeChoice = c;
  root.dataset.theme = c === 'dark' || (c === 'system' && media.matches) ? 'dark' : 'light';
  if (themeBtn) { themeBtn.replaceChildren(icon(THEMES[c][0])); themeBtn.title = THEMES[c][1]; themeBtn.setAttribute('aria-label', THEMES[c][1]); }
  if (save) { try { localStorage.setItem('aerish-theme', c); } catch (_) { /* storage blocked */ } }
}
applyTheme(root.dataset.themeChoice || 'system');
media.addEventListener('change', () => applyTheme(root.dataset.themeChoice));
if (themeBtn) themeBtn.addEventListener('click', () => applyTheme({ system: 'light', light: 'dark', dark: 'system' }[root.dataset.themeChoice], true));

// ---- Language --------------------------------------------------------------
const langBtn = $('#lang');
if (langBtn) {
  langBtn.addEventListener('click', () => {
    document.cookie = 'aerish_lang=' + (lang === 'id' ? 'en' : 'id') + '; Path=/; Max-Age=31536000; SameSite=Lax';
    location.reload();
  });
}

// ---- Menus -----------------------------------------------------------------
const userBtn = $('#user-btn'); const userMenu = $('#user-menu');
if (userBtn && userMenu) {
  const show = (on) => { userMenu.hidden = !on; userBtn.setAttribute('aria-expanded', String(on)); };
  userBtn.addEventListener('click', (e) => { e.stopPropagation(); show(userMenu.hidden); if (!userMenu.hidden) $('a,button', userMenu).focus(); });
  document.addEventListener('click', (e) => { if (!userMenu.contains(e.target)) show(false); });
  userMenu.addEventListener('keydown', (e) => { if (e.key === 'Escape') { show(false); userBtn.focus(); } });
}
const navBtn = $('#nav-open'); const side = $('#side');
if (navBtn && side) {
  let scrim = null;
  const openNav = (on) => {
    document.body.classList.toggle('nav-open', on);
    navBtn.setAttribute('aria-expanded', String(on));
    if (scrim) { scrim.remove(); scrim = null; }
    for (const el of [$('.topbar'), $('#main')]) el.inert = on; // Tab stays in the menu
    if (on) { scrim = document.createElement('div'); scrim.className = 'nav-scrim'; scrim.addEventListener('click', () => openNav(false)); document.body.append(scrim); ($('.nav-link[aria-current]', side) || $('.nav-link', side)).focus(); }
  };
  const closeNav = () => { openNav(false); navBtn.focus(); };
  $('#nav-close').addEventListener('click', closeNav);
  matchMedia('(min-width: 1081px)').addEventListener('change', () => { if (document.body.classList.contains('nav-open')) openNav(false); });
  navBtn.addEventListener('click', () => openNav(!document.body.classList.contains('nav-open')));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && document.body.classList.contains('nav-open')) closeNav(); });
}
// ---- Folded menu: icons only, for more room; remembered on this device ----------
const fold = $('#side-fold');
if (fold) {
  const apply = (rail) => {
    root.dataset.side = rail ? 'rail' : 'open';
    fold.setAttribute('aria-expanded', String(!rail)); fold.setAttribute('aria-label', rail ? t('Expand menu') : t('Collapse menu')); fold.title = fold.getAttribute('aria-label');
    for (const a of side.querySelectorAll('.nav-link')) { if (rail) a.title = $('span', a).textContent; else a.removeAttribute('title'); }
  };
  apply(root.dataset.side === 'rail');
  fold.addEventListener('click', () => {
    const rail = root.dataset.side !== 'rail'; apply(rail);
    try { localStorage.setItem('aerish-side', rail ? 'rail' : 'open'); } catch (_) { /* storage blocked */ }
  });
}
// "/" jumps to the search box, as in most admin tools.
document.addEventListener('keydown', (e) => {
  if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) return;
  const box = $('#top-search') || $('main input[type="search"]');
  if (box) { e.preventDefault(); box.focus(); }
});

// ---- 2-step sign-in reminder: hidden for a week once dismissed ---------------
const nudge = $('#mfa-nudge');
if (nudge) {
  let until = 0;
  try { until = Number(localStorage.getItem('aerish-mfa-later') || 0); } catch (_) { /* storage blocked */ }
  nudge.hidden = Date.now() < until;
  $('#mfa-nudge-x').addEventListener('click', () => { nudge.hidden = true; try { localStorage.setItem('aerish-mfa-later', String(Date.now() + 7 * 864e5)); } catch (_) { /* storage blocked */ } });
}

// ---- Engine status, on every page --------------------------------------------
const dot = $('#engine-dot'); const text = $('#engine-text');
if (dot && text) {
  const show = (tone, label) => { dot.className = 'dot ' + tone; text.textContent = label; $('#engine').title = label; };
  // An emergency setting of the engine counts more than what every page says about the sites.
  const bar = h('div', { id: 'engine-override', style: 'margin-bottom:20px', hidden: true }); $('#main').prepend(bar);
  let told = '';
  const forced = (o) => {
    if (JSON.stringify(o || null) === told) return;
    told = JSON.stringify(o || null); bar.hidden = !o;
    fill(bar, o ? notice([h('b', tServer(o.title)), h('div', tServer(o.text))], ['off', 'monitor'].includes(o.mode) ? 'danger' : 'warn') : null);
  };
  const check = async () => {
    try {
      const s = await api('/api/status');
      const e = s.engine || {};
      if (e.state === 'ok') show('ok', t('WAF running'));
      else if (e.state === 'degraded') show('warn', t('WAF needs attention'));
      else if (e.state === 'down') show('danger', t('WAF not responding'));
      else show('', t('WAF status unknown'));
      forced(s.override);
      const count = $('[data-nav="overview"] .count');
      if (count) count.remove();
      if (s.attention > 0) { const c = document.createElement('span'); c.className = 'count'; c.textContent = s.attention; $('[data-nav="overview"]').append(c); }
    } catch (e) {
      // 403: this person has to choose a password or a second step first, and nothing is wrong.
      if (e.status === 401 || e.status === 403) show('', t('WAF status unknown')); else show('danger', t('Console not responding'));
    }
  };
  poll(check, 20000);
  addEventListener('aerish-may-ask', check); // page-security.js: that is done now
}

// ---- Sign-in form: no double submit --------------------------------------------
const login = $('#login-form');
if (login) login.addEventListener('submit', () => $('#login-submit').setAttribute('aria-busy', 'true'));
addEventListener('pageshow', () => { const b = $('#login-submit'); if (b) b.removeAttribute('aria-busy'); });
