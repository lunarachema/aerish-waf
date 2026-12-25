'use strict';

/*
 * Aerish WAF - User-Agent classifier (zero-dependency).
 *
 * Turns a raw User-Agent string into the dimensions the dashboard's "Client
 * Intelligence" panels need: a coarse CLIENT CLASS (is this a real browser, a
 * scripting library, a crawler, or an offensive-security tool?), plus browser /
 * OS / device-type labels. This is what gives the operator SafeLine-style
 * visibility into WHO is hitting the WAF, not just from where.
 *
 * Deliberately heuristic + conservative: we only need good aggregate buckets,
 * not forensic precision. Order matters - the most specific / most dangerous
 * signatures (attack tools, then libraries, then bots) are checked before the
 * generic browser detection, because many tools spoof a "Mozilla/5.0" prefix.
 *
 * parseUA(ua) never throws and always returns every field (Unknown fallbacks).
 */

// Offensive-security / pentest / vuln scanners. clientClass 'tool' - the most
// important bucket to surface: these are almost never legitimate traffic.
const TOOLS = [
  [/sqlmap/i, 'sqlmap'],
  [/nikto/i, 'Nikto'],
  [/nmap|zmap|masscan|zgrab/i, 'Nmap/Scanner'],
  [/nuclei/i, 'Nuclei'],
  [/(dirbuster|gobuster|feroxbuster|ffuf|wfuzz|dirsearch)/i, 'Dir brute-forcer'],
  [/wpscan/i, 'WPScan'],
  [/(acunetix|netsparker|nessus|openvas|nexpose|qualys|arachni|w3af|skipfish)/i, 'Vuln scanner'],
  [/(hydra|medusa|patator)/i, 'Credential brute-forcer'],
  [/(commix|xsser|jaeles|whatweb)/i, 'Exploit tool'],
  [/burp|zaproxy|(^|\s)zap(\s|\/)/i, 'Web proxy scanner'],
  [/metasploit|nuclei|havij|joomscan/i, 'Exploit tool'],
];

// Scripting libraries / HTTP clients (clientClass 'library'). Legitimate for
// APIs, but worth distinguishing from real browsers.
const LIBRARIES = [
  [/curl\/?([\d.]+)?/i, 'curl'],
  [/wget/i, 'Wget'],
  [/python-requests|python-urllib|aiohttp|httpx/i, 'Python HTTP'],
  [/go-http-client/i, 'Go http'],
  [/(java|apache-httpclient|okhttp)/i, 'Java/OkHttp'],
  [/(node-fetch|axios|got|undici)/i, 'Node HTTP'],
  [/(guzzle|php)/i, 'PHP HTTP'],
  [/(ruby|faraday)/i, 'Ruby HTTP'],
  [/(postman|insomnia|httpie|restsharp)/i, 'API client'],
  [/libwww-perl|lwp::/i, 'Perl LWP'],
];

// Well-behaved crawlers / bots (clientClass 'bot').
const BOTS = [
  [/googlebot|google-inspectiontool|apis-google|mediapartners-google/i, 'Googlebot'],
  [/bingbot|adidxbot|msnbot/i, 'Bingbot'],
  [/yandexbot/i, 'YandexBot'],
  [/duckduckbot/i, 'DuckDuckBot'],
  [/baiduspider/i, 'Baiduspider'],
  [/(ahrefsbot|semrushbot|mj12bot|dotbot|petalbot|dataforseo)/i, 'SEO crawler'],
  [/(facebookexternalhit|twitterbot|slackbot|discordbot|telegrambot|whatsapp|linkedinbot)/i, 'Social preview'],
  [/(uptimerobot|pingdom|statuscake|site24x7)/i, 'Uptime monitor'],
  [/(bot|spider|crawler|crawl)\b/i, 'Generic bot'],
];

// Real browsers (clientClass 'browser'). Order: derivatives before the base
// engine they embed (Edge/Opera/Brave/Samsung report "Chrome" too).
const BROWSERS = [
  [/edg(a|ios)?\//i, 'Edge'],
  [/opr\/|opera/i, 'Opera'],
  [/samsungbrowser/i, 'Samsung Internet'],
  [/(ucbrowser|ucweb)/i, 'UC Browser'],
  [/brave/i, 'Brave'],
  [/vivaldi/i, 'Vivaldi'],
  [/firefox|fxios/i, 'Firefox'],
  [/chrome|crios|chromium/i, 'Chrome'],
  [/safari/i, 'Safari'],
  [/msie|trident/i, 'Internet Explorer'],
];

function detectOS(ua) {
  if (/windows nt|win32|win64|windows/i.test(ua)) return 'Windows';
  if (/android/i.test(ua)) return 'Android';
  if (/(iphone|ipad|ipod|ios)/i.test(ua)) return 'iOS';
  if (/mac os x|macintosh|macos/i.test(ua)) return 'macOS';
  if (/cros/i.test(ua)) return 'ChromeOS';
  if (/(linux|x11|ubuntu|debian|fedora|centos)/i.test(ua)) return 'Linux';
  if (/(freebsd|openbsd|netbsd)/i.test(ua)) return 'BSD';
  return 'Unknown';
}

function detectDeviceType(ua, clientClass) {
  if (clientClass === 'tool') return 'Tool';
  if (clientClass === 'bot') return 'Bot';
  if (/(ipad|tablet|kindle|playbook|nexus 7|nexus 9|sm-t)/i.test(ua)) return 'Tablet';
  if (/(mobile|iphone|ipod|android.*mobile|windows phone|blackberry|opera mini)/i.test(ua)) return 'Mobile';
  if (clientClass === 'library') return 'Server';
  if (clientClass === 'browser') return 'Desktop';
  return 'Other';
}

function firstMatch(ua, table) {
  for (const [re, name] of table) if (re.test(ua)) return name;
  return null;
}

/**
 * Classify a raw User-Agent string.
 * @returns {{clientClass:string, browser:string, os:string, deviceType:string, family:string}}
 *   clientClass: 'tool' | 'library' | 'bot' | 'browser' | 'unknown'
 *   family: the single best label for grouping (tool/library/bot name, else browser)
 */
function parseUA(uaRaw) {
  const ua = String(uaRaw || '').trim();
  if (!ua) {
    return { clientClass: 'unknown', browser: 'None (empty UA)', os: 'Unknown', deviceType: 'Other', family: 'None (empty UA)' };
  }

  // 1) Offensive tools first (they frequently spoof a browser prefix).
  const tool = firstMatch(ua, TOOLS);
  if (tool) {
    return { clientClass: 'tool', browser: tool, os: detectOS(ua), deviceType: 'Tool', family: tool };
  }
  // 2) Crawlers / bots (before libraries: some bots use library-ish tokens).
  const bot = firstMatch(ua, BOTS);
  if (bot) {
    return { clientClass: 'bot', browser: bot, os: detectOS(ua), deviceType: 'Bot', family: bot };
  }
  // 3) Scripting libraries / HTTP clients.
  const lib = firstMatch(ua, LIBRARIES);
  if (lib) {
    return { clientClass: 'library', browser: lib, os: detectOS(ua), deviceType: detectDeviceType(ua, 'library'), family: lib };
  }
  // 4) Real browsers.
  const browser = firstMatch(ua, BROWSERS);
  if (browser) {
    return { clientClass: 'browser', browser, os: detectOS(ua), deviceType: detectDeviceType(ua, 'browser'), family: browser };
  }
  // 5) Bare "Mozilla/5.0" with nothing else, or anything unrecognized.
  return { clientClass: 'unknown', browser: 'Unknown', os: detectOS(ua), deviceType: 'Other', family: 'Unknown' };
}

module.exports = { parseUA };
