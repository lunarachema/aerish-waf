# What can I switch on?

[Bahasa Indonesia](../fitur.md)

A new site is protected from common attacks without this page. Here are additions for particular needs. All of them are **off until you switch them on**, except the virtual patches.

**Always in the same order:**

1. In the Console open **Sites**, choose the site, open the topic.
2. Choose **Watch only** where it exists, and save. Visitors notice nothing.
3. Some days later open **Events**. Are there ordinary visitors? Loosen the number, or make an [exception](false-positives.md).
4. Only then choose **Block**. If it was wrong, go back to **Watch only**: it takes effect within seconds, without a restart.

| Feature | For whom | Topic on the page of the site | Watch first |
| --- | --- | --- | --- |
| [Compression](#compression) | Sites that open slowly on phones | Speed | not needed |
| [Answers from memory](#answers-from-memory) | An application server that is busy with pictures and CSS | Speed | no, try one folder first |
| [Visitors stay on one server](#several-servers) | Two or more application servers | Address and server | not needed |
| [Maintenance page](#maintenance-page) | While you update the application | Address and server | your own address is excepted |
| [Paths and sign-in](#paths-and-sign-in) | Admin pages, an API on another server | Paths and sign-in | no, try a new address first |
| [GraphQL](#graphql) | Applications with `/graphql` | API | yes |
| [Tokens (JWT)](#tokens-jwt) | APIs with Auth0, Keycloak, Microsoft, Google and others | API | yes |
| [WebSocket](#websocket) | Chats, live lists, games | Attack protection | yes |
| [Your own rules](#your-own-rules) | A hole you cannot close yet, bots that disturb | Your own rules | yes |
| [AI crawlers](#ai-crawlers) | Who does not want to train AI | Limits and bots | no |
| [Virtual patches](#virtual-patches) | Everybody; already on | System | follow the mode of the site |
| [CrowdSec](#crowdsec) | Who uses CrowdSec already | outside of the Console | yes |

In the commands, replace `www.example.com` with your site. In Kubernetes most of this is also on the page **Kubernetes**: [guide](../../deployment/kubernetes/README.en.md).

## Guides for applications

[WordPress](applications/wordpress.md) · [Nextcloud](applications/nextcloud.md) · [Laravel](applications/laravel.md) · [Next.js](applications/nextjs.md)

## Compression

CSS, JavaScript, SVG and JSON travel as gzip when the application server does not pack them. 100 KB of JavaScript become about 36 KB.

- **Switch on:** **Speed**, **Pack answers**.
- **Check:** you should see `content-encoding: gzip`.

  ```bash
  curl -s -o /dev/null -D - -H 'Accept-Encoding: gzip' https://www.example.com/assets/app.css | grep -i '^content-encoding'
  ```

- **Pack whole pages (HTML) too** is a separate choice, and usually best left off. From the size of a packed page an attacker can guess a secret on a page that also shows a text of his choice, for example
  the words of a search (BREACH).
- **Limits:** answers under 1400 bytes and those that your server packs itself stay as they are. Only gzip, no Brotli.

## Answers from memory

The WAF keeps files that are the same for everybody in its memory. The application server has less to do, and those files stay available for up to a day while it is down.

**The danger:** what is kept is shown to everybody. The WAF does not look at cookies; it believes the application. If the application calls the page "My account" `public`, other people can see it.

| Good | Never |
| --- | --- |
| `/assets/`, `/build/`, `/_next/static/`, `/images/` | `/`, `/account/`, `/cart/`, `/api/`, pages behind a sign-in |

- **Switch on:** **Speed**, **Keep answers in memory**. Under **Folders to keep** start with one folder, for example `/assets/`.
- **The application has to agree:** only answers with `Cache-Control: public, max-age=...` (or `s-maxage`) are kept. `max-age` without `public` is not enough. In nginx, add this to the `location` that serves the folder already:

  ```nginx
  add_header Cache-Control "public, max-age=86400";
  ```

- **Check:** run it twice. First `miss`, then `hit`.

  ```bash
  curl -s -o /dev/null -D - https://www.example.com/assets/app.css | grep -i '^x-aerish-cache'
  ```

  Always `miss`? The application does not call it `public`, or the answer has a `Set-Cookie`. An address with a `?`, for example `app.css?ver=2`, is kept from the second visit on. Nothing at all? The folder is not in the list.
- **You changed a file under the same name:** press **Empty the memory**. The browsers of visitors use their own copy until `max-age` is over, so a new name for every version is safer.
- **Limits:** only `GET` and answers with 200 of up to 1 MB, in memory, so it is empty after a restart. 64 MB per site by default. All sites together take at most an eighth of `WAF_MEMORY`, so 128 MB of the default 1 GB (`RESPONSE_CACHE_MB` in `.env`).
  Pages that need a token or a client certificate are never kept.

## Several servers

Add the second server under **Address and server**, **Add a server**. The load is shared, and a server that is down is left out by itself.

- **Keep a visitor on the same server:** switch it on when visitors are suddenly signed out or their cart is empty. That is the sign of an application that keeps sessions on its own server. The WAF sets a cookie `__aerish_srv`, which does not
  contain the address of the server. When that server fails, the visitor goes to another one and has to sign in again.
- **Check:** you should see `__aerish_srv`.

  ```bash
  curl -s -o /dev/null -D - https://www.example.com/ | grep -i '__aerish_srv'
  ```

- **Leave out a server that mostly answers with errors** (under **Connection details**) is on already. The last server is never left out.
- **Limits:** programs that keep no cookies, for example some phone apps, are still shared evenly. If the application can, keep its sessions in Redis or a database instead.

## Maintenance page

- **Switch on:** **Address and server**, **Show a maintenance page**. Put your own IP address into **These addresses still see the site**, so that you can check your work. **Until** opens the site by itself.
- **Check** from another address, for example a phone without Wi-Fi. Or you should see `503`:

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' https://www.example.com/
  ```

- Search engines are told that it is only for a while (`Retry-After`), and the certificate is still renewed.
- **Limits:** APIs and webhooks get the 503 too. Payment services usually send again; look up what yours does.

## Paths and sign-in

Two things in one place: **a sign-in in front of a page**, and **another server for a path**. Topic **Paths and sign-in**, **Add a path**.

**A password in front of the admin pages**

1. Path `/admin` (also covers `/admin/users`, not `/administrator`), **Ask for a sign-in?** choose **Names and passwords**, add the people.
2. **Check:** `401` without the password, `200` with it.

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' https://www.example.com/admin
   curl -s -o /dev/null -w '%{http_code}\n' -u ana https://www.example.com/admin
   ```

**An API on another server:** path `/api`, **Who answers?** choose **Another server**. With **Without this path** that server gets `/users` when a visitor opens `/api/users`.

**One sign-in for many applications, with a second factor:** choose **A sign-in service**: oauth2-proxy, Authelia or Authentik, which you run yourself. The addresses are filled in. Connect its container to `aerish_edge` and
write its name into `APP_CONTAINERS`. Complete example: [Console API](../19-console-api.md#path-dan-login) (in Indonesian).

- **There is no watching first.** The sign-in counts at once, also in the mode Watch only. Try it with a path that nobody uses yet.
- **Phone apps, webhooks and payment notices cannot sign in.** Give their address an entry of its own without a sign-in, for example `/admin/webhook`. The Console warns you that this entry is open.
- Switch on HTTPS first; without it the password can be read in the network.
- When the sign-in service is down, nobody gets in.

## GraphQL

One GraphQL request can hold a hundred password attempts, or ask for data so deep that the server stands still. Ordinary request limits do not see that.

- **Switch on:** **API**, **GraphQL**, **Watch only**. Leave the numbers empty to begin with: depth 15, fields at the top 20, aliases 15, 10 queries per request.
- **Do people sign in through GraphQL?** Set **Queries in one request** to `1`. The other limits count for each query.
- **Refuse questions about the schema** for an API that is not open to other developers. GraphiQL then does not work on this site.
- **Check:** 20 aliases. While watching, the event **GraphQL query refused** is recorded; while blocking, the answer is `403`.

  ```bash
  Q=$(printf 'a%s:__typename ' $(seq 20))
  curl -s -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' -d "{\"query\":\"{$Q}\"}" https://www.example.com/graphql
  ```

- **Limits:** queries sent through a WebSocket, and persisted queries without a text, are not counted. While blocking, packed requests and requests over 4 MB are refused too (forms with files may be larger).

## Tokens (JWT)

Only requests with a valid token of your sign-in service reach the API. The application still has to check **what** that person may do.

- **Switch on:** **API**, **Signed sign-in tokens (JWT)**, **Watch only**, then fill in from this table:

| Service | Address of the public keys | Issuer (iss) | Audience (aud) |
| --- | --- | --- | --- |
| [Auth0](https://auth0.com/docs/secure/tokens/json-web-tokens/locate-json-web-key-sets) | `https://NAME.auth0.com/.well-known/jwks.json` | `https://NAME.auth0.com/` | *Identifier* of your API |
| [Keycloak](https://www.keycloak.org/securing-apps/oidc-layers) | `https://HOST/realms/NAME/protocol/openid-connect/certs` | `https://HOST/realms/NAME` | look into the token |
| [Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens) (token v2.0) | `https://login.microsoftonline.com/TENANT/discovery/v2.0/keys` | `https://login.microsoftonline.com/TENANT/v2.0` | application ID of your API |
| [Google](https://accounts.google.com/.well-known/openid-configuration) (ID token) | `https://www.googleapis.com/oauth2/v3/certs` | `https://accounts.google.com` | *Client ID* |
| [Amazon Cognito](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html) | `https://cognito-idp.REGION.amazonaws.com/POOL/.well-known/jwks.json` | `https://cognito-idp.REGION.amazonaws.com/POOL` | *Client ID* for ID tokens. Access tokens have no `aud`: leave it empty |
| [Firebase](https://firebase.google.com/docs/auth/admin/verify-id-tokens) | `https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com` | `https://securetoken.google.com/PROJECT` | project ID |
| [Supabase](https://supabase.com/docs/guides/auth/signing-keys) | `https://PROJECT.supabase.co/auth/v1/.well-known/jwks.json` | `https://PROJECT.supabase.co/auth/v1` | `authenticated` |

  Taken from their documentation on 30 December 2026. Not tried with real tokens of these services, so compare with a token of your own (needs `jq`):

  ```bash
  read -rsp 'Token: ' TOKEN
  ```

  ```bash
  echo "$TOKEN" | jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | {iss, aud}'
  ```

- **Fill in the audience.** Google and Microsoft sign the tokens of many applications with the same keys. Without an audience, tokens of other applications are accepted too.
- **Pages without a token:** the sign-in page, webhooks and health checks, for example `/login`. Everything else needs a token, ordinary pages too.
- **Is the token in a cookie?** Fill in **Name of the cookie** under **More about the token**.
- **Check** after you chose Block: `401` without a token, `200` with one. While watching, look at the event **Sign-in token not valid**; it says why.

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' https://www.example.com/api/orders
  curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" https://www.example.com/api/orders
  ```

- **Limits:** tokens with a shared secret (HS256) cannot be checked; older Supabase projects still use it. A token that the service withdraws stays valid until its time is over. If the WAF server cannot open the address of the keys and never
  fetched them, all requests get 503; paste the keys into **Or paste the public keys** where that must not happen.

## WebSocket

Without this only the opening of the connection is checked, and the messages in it pass unread.

- **Switch on:** **Attack protection**, **Messages in WebSockets**, **Watch only**.
- **Check** in the console of the browser, on a page of your site (change the address `/ws`). While blocking you see `1008`; while watching there is an event.

  ```js
  s = new WebSocket('wss://' + location.host + '/ws'); s.onopen = () => s.send('{"text":"\' OR 1=1--"}'); s.onclose = (e) => console.log(e.code)
  ```

- **Stay with Watch only** for terminals, SQL consoles and code editors in the browser. Of 199 honest messages in our test the level Standard refuses 18, almost all of them commands or code pasted into a chat.
- **Limits:** a message may have 64 KB (can be changed); while blocking, a larger one ends the connection. Binary messages that are not text pass unread. An attack that is spread over several messages is not recognised. The compression of
  WebSockets is switched off, so messages take more bandwidth.

## Your own rules

For what only you know: a plugin with a hole, a certain bot, an old API that you want to close. **Your own rules**, **Add a rule**. All conditions must fit, at most 8.
Begin with **Only record**, look at **Events**, then change to **Refuse**.

| What for | If | And if | Then |
| --- | --- | --- | --- |
| 1. PHP in the upload folder of WordPress: almost always a back door | Page address matches the pattern (ignoring case) `^/wp-content/uploads/.*\.php` | | Refuse |
| 2. XML-RPC, when you do not use the WordPress phone app or Jetpack | Page address is exactly `/xmlrpc.php` | | Refuse |
| 3. A hole in a plugin until it is updated | Page address: this page or below it, `/wp-json/example/v1/import` | Request method: `POST`, `PUT` | Refuse |
| 4. A webhook without a signature. Whether the signature is right is still checked by the application | Page address: `/webhook/payment` | Request header `X-Signature` is missing or empty | Refuse |
| 5. Debug mode from outside | Parameter in the address `debug`: one of `1`, `true`, `on` | | Refuse |
| 6. A bot that burdens the search | Page address: `/search` | Request header `User-Agent` contains `ExampleBot` | Refuse |
| 7. Sign-in from countries where you have no users | Page address: `/login` | Country: one of your choice | Check the browser |
| 8. False registrations by programs | Page address: `/register` | | Check the browser |
| 9. Who still uses the old API? | Page address: `/api/v1` | | Only record |
| 10. Somebody looks for copies of your site | Page address matches the pattern `^/[^/]+\.(zip\|7z\|rar\|tar\|tgz\|gz)$` | | Only record |

All ten were tried in the WAF engine with requests that must fit and requests that must pass.

<details>
<summary>The ten rules as JSON, for the API</summary>

Save it as `rules.json`. **This command replaces all own rules of the site**, so delete what you do not need and add those that exist already.
A rule without `action` refuses at once. Write `"action": "log"` into it if you want to record first.

```json
{"custom_rules": [
  {"description": "PHP in the upload folder", "when": [{"field": "path", "op": "regex_i", "value": "^/wp-content/uploads/.*\\.php"}]},
  {"description": "XML-RPC closed", "when": [{"field": "path", "op": "equals", "value": "/xmlrpc.php"}]},
  {"description": "Hole in the example plugin, until the update", "when": [{"field": "path", "op": "prefix", "value": "/wp-json/example/v1/import"}, {"field": "method", "op": "in", "value": ["POST", "PUT"]}]},
  {"description": "Webhook without a signature", "when": [{"field": "path", "op": "prefix", "value": "/webhook/payment"}, {"field": "header", "name": "X-Signature", "op": "equals", "value": ""}]},
  {"description": "Debug mode from outside", "when": [{"field": "arg", "name": "debug", "op": "in", "value": ["1", "true", "on"]}]},
  {"description": "Example bot in the search", "when": [{"field": "path", "op": "prefix", "value": "/search"}, {"field": "header", "name": "User-Agent", "op": "contains", "value": "ExampleBot"}]},
  {"description": "Sign-in from countries without users", "action": "challenge", "when": [{"field": "path", "op": "prefix", "value": "/login"}, {"field": "country", "op": "in", "value": ["AQ", ""]}]},
  {"description": "Registration page", "action": "challenge", "when": [{"field": "path", "op": "prefix", "value": "/register"}]},
  {"description": "Who still uses the old API", "action": "log", "when": [{"field": "path", "op": "prefix", "value": "/api/v1"}]},
  {"description": "Copies of the site in the main folder", "action": "log", "when": [{"field": "path", "op": "regex_i", "value": "^/[^/]+\\.(zip|7z|rar|tar|tgz|gz)$"}]}
]}
```

Run this on the server of the WAF. Make an [API key](../19-console-api.md#masuk) (in Indonesian) with the role `operator` on the page **Users**; `SITE-ID` is in the address bar of the browser while the site is open.

```bash
read -rsp 'API key: ' AERISH_TOKEN
```

```bash
curl -X PATCH -H "Authorization: Bearer $AERISH_TOKEN" -H "Content-Type: application/json" -d @rules.json http://127.0.0.1:4000/api/sites/SITE-ID
```

Countries are codes of two letters (`AQ` is only an example), and `""` means unknown. All fields: [Console API](../19-console-api.md#pengaturan-situs) (in Indonesian).
</details>

- Phone apps and other programs cannot pass **Check the browser**. Do not use it for `/api`.
- **Your own rules count in every mode**, also while the site is in Watch only.
- They are read from top to bottom; put those that refuse above those that check the browser.
- **Limits:** a field of a form (POST) cannot be a condition, only parameters in the address, headers and cookies.

## AI crawlers

Refuses programs that say they collect pages to train AI: GPTBot, ClaudeBot, CCBot, Bytespider and others. Search engines, and assistants that open one page for a person, are not refused.

- **Switch on:** **Limits and bots**, **Refuse crawlers for AI training**. It counts at once, also while the site is in Watch only.
- **Check:** `403`, and `/robots.txt` still gives the `200` or `404` of your application.

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' -A 'GPTBot/1.2' https://www.example.com/
  curl -s -o /dev/null -w '%{http_code}\n' -A 'GPTBot/1.2' https://www.example.com/robots.txt
  ```

- **Limits:** only those that give their name. A program that pretends to be a browser is not found; request limits help against it. Say it in `robots.txt` as well.

## Virtual patches

Special rules for a single known hole in the software behind the WAF, until you can update it. **They are on for all sites** and follow the mode: Watch only records, Block refuses.
A patch buys time and does not replace the update: attackers look for other shapes.

| Hole | Software | What happens |
| --- | --- | --- |
| CVE-2026-109618, CVE-2026-109619 (PHP2Shell) | PHP | refused |
| CVE-2026-115560, CVE-2026-126714 (phpAfterShell) | PHP | the usual way in is refused; update PHP |
| CVE-2026-132825 (Ruby2Shell) | Ruby (Rack) | refused |
| CVE-2026-114938 (Java4Shell) | Java | only recorded, because honest tokens can look like it |

- **Check:** the page **System**, line **Virtual patches are in use**. This request gets `403` in the mode Block:

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' -F 'PHP_SESSION_UPLOAD_PROGRESS=1' -F 'file=text;filename=a.txt' https://www.example.com/
  ```

- **Does your PHP application show the progress of uploads** with `session.upload_progress`? It sends the same field and is refused too (rule 10063). Update PHP first, then make an exception for the upload page only: **Attack protection**,
  **Exceptions**, **Add an exception**, search for `10063` and tick the result, page address for example `/upload.php`, **Only this address**, and under **More precise** the method `POST`.
- **New patches come with a new version:** `./aerish upgrade`. Between two versions replace a single file:

  ```bash
  cd /opt/aerish-waf/deployment/local/waf
  curl -fLo vpatch.new https://raw.githubusercontent.com/lunarachema/aerish-waf/main/deployment/local/waf/aerish-vpatch.conf && cp vpatch.new aerish-vpatch.conf
  rm -f vpatch.new
  ```

  The WAF reads it within seconds, without a restart. When the new file has a mistake, the old rules stay in
  use and the page **System** says why. Installed from the source with git? Before you go to the next version put that file back: `git checkout -- deployment/local/waf/aerish-vpatch.conf`.
  In Kubernetes the file is part of the image, so it only comes with a new version.
- **Limits:** sites in the mode Off and pages without inspection have no patches.

## CrowdSec

Do you use [CrowdSec](https://docs.crowdsec.net) for SSH or mail already? A small script turns its decisions into temporary bans in the WAF, and a parser lets CrowdSec learn from the attacks that the WAF refused. Begin with `DRY_RUN=true`: the script only
says what it would do. By default it takes only the decisions of your own CrowdSec, not the community list. How to install it, and its limits: [CrowdSec and Aerish WAF](../../deployment/integrations/crowdsec/README.md).
