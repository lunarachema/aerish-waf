'use strict';
// The engine notes in its own words why it refused a visitor ("detail"). This turns that
// into one precise sentence. No match = the general text of the kind of event is shown.
// [pattern, translation key, names of the captured parts, advice that fits better]
const ALLOW = 'If this visitor should get in, add the address to the trusted addresses of the site.';
const UPLOAD = 'If this file is wanted, set "Uploaded files" of the site to "Watch only", or add the page to the pages that are not inspected.';
const TYPES = 'If visitors should send such files, add the type to the allowed file types of the site.';
const DOC = 'If the request is fine, the API description is out of date: upload a new one, or only record such requests for now.';
const doc = (problem, key, ...names) => [new RegExp('^against the API description: (.+?) ' + problem + '$'), key, ['name', ...names], DOC];
const TOKEN = 'If this address should be open without signing in, add it to the addresses without a token in the API settings of the site.';
const CLOCK = 'If it happens to everybody, compare the clocks of the servers.';
const LIMITS = 'If one of your own applications sends it, raise this limit in the API settings of the site.';
const FORM = 'If one of your own applications sends it, have its requests changed, or only record such queries for now.';
const SOCKET = 'If one of your own applications sends such messages, only record them for now in the WebSocket settings of the site.';
const query = (problem, key, names = [], advice = LIMITS) => [new RegExp('^GraphQL: ' + problem + '$'), key, names, advice];
const REASONS = [
  [/^on the site's block list$/, 'The address is on the list of blocked addresses of this site.', [], 'Remove the address from that list if this visitor should get in.'],
  [/^not in the site's allow list$/, 'Only certain addresses may open this site, and this one is not among them.', [], 'Add the address to the only addresses that may open the site, if this visitor should get in.'],
  [/^country (\w+) is blocked$/, 'The country {country} is blocked for this site.', ['country']],
  [/^country (\w+) is not in the list of allowed countries$/, 'The country {country} is not among the countries that may open this site.', ['country']],
  [/^the country of the address is unknown$/, 'Only certain countries may open this site, and the country of this address is unknown.', []],
  [/^a data centre network$/, 'The address belongs to a data centre. Real visitors rarely come from there.', []],
  [/^a VPN or proxy network$/, 'The visitor came through a VPN or proxy.', []],
  [/^banned in the Console$/, 'An administrator blocked this address for a while.', []],
  [/^no user agent$/, 'The program did not say what it is. Browsers always do.', [], ALLOW],
  [/^user agent of the tool (.+)$/, 'The visitor uses {tool}, a tool for finding weak spots.', ['tool'], 'If this is a security test that you ordered, add the address to the trusted addresses of the site.'],
  [/^more than (\d+) requests in (\S+) on (.+)$/, 'More than {n} requests in {time} on {path}, against the rule you set for this page.', ['n', 'time', 'path']],
  [/^the header (\S+) is missing$/, 'The request has no {name} header, and you require it for this API.', ['name']],
  [/^the method (\S+) is not allowed$/, 'The method {name} is not allowed for this API.', ['name']],
  [/^not in the OpenAPI file: (.+)$/, 'This address is not in the API description you uploaded: {name}', ['name']],
  doc('is missing', '{name} is missing, and the API description requires it.'),
  doc('is not in the description', '{name} is not in the API description.'),
  doc('has the wrong type, expected (.+)', '{name} has the wrong type. The API description expects {wanted}.', 'wanted'),
  doc('is not one of the listed values', '{name} has a value that is not among the choices in the API description.'),
  doc('is smaller than (\\S+)', '{name} is smaller than {n}, the smallest value in the API description.', 'n'),
  doc('is larger than (\\S+)', '{name} is larger than {n}, the largest value in the API description.', 'n'),
  doc('is not larger than (\\S+)', '{name} must be larger than {n} according to the API description.', 'n'),
  doc('is not smaller than (\\S+)', '{name} must be smaller than {n} according to the API description.', 'n'),
  doc('is not a multiple of (\\S+)', '{name} must be a multiple of {n} according to the API description.', 'n'),
  doc('is shorter than (\\d+) characters', '{name} is shorter than {n} characters, the shortest length in the API description.', 'n'),
  doc('is longer than (\\d+) characters', '{name} is longer than {n} characters, the greatest length in the API description.', 'n'),
  doc('has fewer than (\\d+) entries', '{name} has fewer than {n} entries, the smallest number in the API description.', 'n'),
  doc('has more than (\\d+) entries', '{name} has more than {n} entries, the largest number in the API description.', 'n'),
  doc('has fewer than (\\d+) fields', '{name} has fewer than {n} fields, the smallest number in the API description.', 'n'),
  doc('has more than (\\d+) fields', '{name} has more than {n} fields, the largest number in the API description.', 'n'),
  doc('is in the list twice', '{name} is in the list twice, and the API description does not allow that.'),
  doc('does not have the expected entries', '{name} does not contain the entries that the API description expects.'),
  doc('is not a valid (\\S+)', '{name} is not written as {format}, as the API description expects.', 'format'),
  doc('does not fit the pattern', '{name} does not fit the pattern in the API description.'),
  doc('fits none of the listed forms', '{name} fits none of the forms in the API description.'),
  doc('fits more than one of the listed forms', '{name} fits several forms in the API description, but only one is allowed.'),
  doc('(?:has a form that is not allowed|is not allowed)', '{name} has a form that the API description rules out.'),
  doc('is not valid JSON', '{name} is not valid JSON.'),
  doc('has no type', 'The request does not say what kind of content it sends (Content-Type).'),
  doc('has contradicting types', 'The request names several kinds of content at the same time (Content-Type).'),
  doc('has a type that is not in the description: (\\S+)', 'The content is sent as {type}, and the API description does not list that kind for this address.', 'type'),
  doc('is nested too deeply', '{name} is nested so deeply that it could not be checked.'),
  [/^against the API description: body is larger than 4 MB and cannot be checked$/, 'The JSON content is larger than 4 MB, so it could not be compared with the API description.', [], 'If your application really takes such large JSON, only record what does not fit the API description.'],
  [/^against the API description: body is compressed and cannot be checked$/, 'The content is compressed, so it could not be compared with the API description.', [], DOC],
  [/^against the API description: body takes too long to check$/, 'Checking the content would take too long. That happens with content built to keep a server busy.', []],
  [/^(\S+) without JSON$/, 'The API only takes JSON, and this request sent something else.', []],
  [/^path_rule block (.+)$/, 'You closed the path {path} for everybody.', ['path'], 'Change the path rule if visitors should get in.'],
  [/^path_rule allow_only_ips (.+) address not listed$/, 'Only certain addresses may open {path}, and this one is not among them.', ['path']],
  [/^path_rule allow_only_ips (.+) method not permitted$/, 'The path {path} does not accept this kind of request.', ['path'], 'Change the path rule if this kind of request is wanted.'],
  [/^a client certificate is required, the request came over plain HTTP$/, 'This site needs a client certificate, and that only works over HTTPS.', []],
  [/^program \((.+)\)$/, 'The file is a program ({type}), whatever its name says.', ['type'], UPLOAD],
  [/^archive \((.+)\)$/, 'The file is an archive ({type}), and this site does not accept archives.', ['type'], UPLOAD],
  [/^content (.+) in a file for \.(\S+)$/, 'The file is sent as .{ext}, but its content is {type}.', ['type', 'ext'], UPLOAD],
  [/^plain text in a file for \.(\S+)$/, 'The file is sent as .{ext}, but it is plain text, for example a script.', ['ext'], UPLOAD],
  [/^unknown content in a file for \.(\S+)$/, 'The file is sent as .{ext}, but its content is something else.', ['ext'], UPLOAD],
  [/^.+ in a picture, sound or film$/, 'The file is sent as a picture, sound or film, but it is something else.', [], UPLOAD],
  [/^extension of a program \(\.(.+)\)$/, 'Files ending in .{ext} can run as a program.', ['ext'], UPLOAD],
  [/^extension \.\(other\)$/, 'This site does not accept files with this ending.', [], TYPES],
  [/^extension \.(\S+)$/, 'This site does not accept files ending in .{ext}.', ['ext'], TYPES],
  [/^content (\S+)$/, 'This site does not accept files of the type {type}.', ['type'], TYPES],
  [/^file without extension$/, 'The file has no ending, and this site only accepts certain kinds of files.', [], TYPES],
  [/^control character in the file name$/, 'The name of the file contains invisible characters, which can deceive a program.', [], UPLOAD],
  [/^file name that is displayed backwards$/, 'The name of the file is written so that a part of it is shown backwards. That hides its real ending.', [], UPLOAD],
  [/^dot at the end of the file name$/, 'The name of the file ends with a dot. Some servers drop it, and then the file has another ending.', [], UPLOAD],
  [/^file name with a hidden part$/, 'The name of the file has a hidden part, which Windows servers read in another way.', [], UPLOAD],
  [/^program hidden behind a second extension$/, 'The name of the file has two endings, and one of them belongs to a program.', [], UPLOAD],
  [/^user agent of the crawler (.+)$/, 'The program calls itself {name}. It collects pages for artificial intelligence.', ['name']],
  [/^the token is missing$/, 'The request carries no sign-in token, and this address requires one.', [], TOKEN],
  [/^more than one token$/, 'The request carries several tokens, so it is not clear which one counts.', []],
  [/^the token is badly formed$/, 'What the request sends as a token is not one that can be read.', [], TOKEN],
  [/^the algorithm of the token is not allowed$/, 'The token is signed with a method that you do not accept.', [], 'If your sign-in service really uses this method, add it to the accepted methods in the API settings of the site.'],
  [/^no key fits the token$/, 'None of the known keys fits the token. It comes from another service, or the service has new keys.', [], 'After a change of keys at your sign-in service this passes by itself within minutes. If it stays, compare the address of the keys in the API settings of the site.'],
  [/^the signature of the token is wrong$/, 'The signature of the token is wrong: somebody changed the token or signed it with another key.', []],
  [/^the token has expired$/, 'The token has expired. That is normal when somebody comes back after a while.', [], CLOCK],
  [/^the token is not valid yet$/, 'The token only becomes valid later. Usually the clock of one of the servers is wrong.', [], CLOCK],
  [/^the token is from another issuer$/, 'The token was issued by another service than the one you named.', [], 'If the service is right, compare its name in the API settings of the site with the field iss of a token.'],
  [/^the token is for another application$/, 'The token was issued for another application.', [], 'If the application is right, compare its name in the API settings of the site with the field aud of a token.'],
  [/^there are no keys to check the token with$/, 'The WAF has no keys yet to check tokens with, so it asked the visitor to try again.', [], 'Check the address of the keys in the API settings of the site. The WAF has to be able to reach it.'],
  query('a depth of (\\d+) \\(limit (\\d+)\\)', 'The query is nested {n} levels deep. You allow {limit}.', ['n', 'limit']),
  query('a depth of more than (\\d+) \\(limit (\\d+)\\)', 'The query is nested more than {n} levels deep. You allow {limit}.', ['n', 'limit']),
  query('a fragment that contains itself has no end', 'A part of the query contains itself, so it would never end.', [], null),
  query('(\\d+) aliases \\(limit (\\d+)\\)', 'The query gives {n} fields a second name. You allow {limit}. Attackers do this to try many passwords in one request.', ['n', 'limit']),
  query('(\\d+) fields at the root \\(limit (\\d+)\\)', 'The query asks for {n} things at once. You allow {limit}.', ['n', 'limit']),
  query('(\\d+) queries in one request \\(limit (\\d+)\\)', 'The request carries {n} queries. You allow {limit}.', ['n', 'limit']),
  query('more than (\\d+) operations, fragments or uses of them', 'The query consists of more than {n} parts. That is too much to check.', ['n'], null),
  query('a question about the schema', 'The query asks for the description of the whole API, and you do not allow that.', [], 'If your developers need it, allow questions about the schema in the API settings of the site, best only for a while.'),
  query('the text cannot be read, .+', 'The query is not valid GraphQL, so it could not be checked.', [], FORM),
  query('a body of more than (\\d+) MB, which cannot be checked', 'The request is larger than {n} MB, so the query inside could not be checked.', ['n'], FORM),
  query('a compressed body, which cannot be checked', 'The request is compressed, so the query inside could not be checked.', [], FORM),
  query('a query behind the files, where it cannot be checked', 'The query stands behind the files of the upload, where it cannot be checked in time.', [], FORM),
  query('.+', 'The request is built so that the query inside cannot be checked for certain.', [], FORM),
  [/^a WebSocket message of more than (\d+) KB$/, 'The message was larger than {n} KB, the limit for messages on this site.', ['n'], 'If one of your own applications sends such messages, raise the limit in the WebSocket settings of the site.'],
  [/^a WebSocket text message that is not UTF-8$/, 'The message says that it is text, but it is not. Such a message can hide something from the WAF.', [], SOCKET],
  [/^the application uses a WebSocket extension that was not asked for$/, 'Your application switched on an extension of the connection that nobody asked for, so its messages cannot be read.', [], 'Ask your developers to switch the extension off, for example the compression of messages.'],
  [/^(?:a WebSocket |an unknown kind of WebSocket |the middle of a WebSocket ).+$/, 'The message is not built the way browsers build it, so it could not be checked.', [], SOCKET],
];
const IN_SOCKET = 'in a WebSocket message';

// { key, params, advice } or null
function reasonOf(detail) {
  for (const [pattern, key, names, advice] of REASONS) {
    const m = pattern.exec(String(detail || ''));
    if (m) return { key, params: Object.fromEntries(names.map((n, i) => [n, m[i + 1]])), advice: advice || null };
  }
  return null;
}
// Everything the note says, as a list: a GraphQL query can break several limits at once, and the
// text of a rule of the owner that only records stands at the end. beside: no reason for the block.
// named: a numbered rule names the event, so the note is not needed to explain it.
function reasonsOf({ detail, threat }, named) {
  let text = String(detail || ''); const out = [];
  if (threat === 'custom_rule') return text ? [{ key: 'This rule of yours matched: {rule}', params: { rule: text } }] : [];
  if (text === IN_SOCKET || text.startsWith(IN_SOCKET + ';')) {
    out.push({ key: 'It was in a message on an open WebSocket connection, not in the request for a page.', params: {}, beside: true });
    text = text.slice(IN_SOCKET.length).replace(/^; /, '');
  }
  const own = (rule) => out.push({ key: 'A rule of yours that only records matched too: {rule}', params: { rule }, beside: true });
  if (named) { if (text) own(text); return out; }
  const problems = (s) => { const g = /^GraphQL: (?!the text cannot)(.*)$/.exec(s); return g ? g[1].split(/, (?!which |where |fragments )/).map((p) => 'GraphQL: ' + p) : [s]; };
  const find = (s) => problems(s).map(reasonOf).filter(Boolean);
  const cut = text.indexOf('; '); const whole = cut < 0 || reasonOf(text) ? find(text) : [];
  if (whole.length) return whole.concat(out);
  if (cut > 0 && find(text.slice(0, cut)).length) { own(text.slice(cut + 2)); return find(text.slice(0, cut)).concat(out); }
  return out;
}
module.exports = { REASONS, reasonOf, reasonsOf };
