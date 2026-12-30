# False positives

[Bahasa Indonesia](../salah-blokir.md) · [Server guide](../../deployment/server/README.en.md) · [Kubernetes guide](../../deployment/kubernetes/README.en.md)

An ordinary visitor was refused, or recorded as an attack? Find the event, then let **that field through, on that page only**. All other
protection stays on. It takes two minutes and the role **Operator** or **Administrator** in the Console.

## Let it through from the event

1. **Ask for the reference number.** It is on the block page that the visitor saw, for example `8e4015e9122bbd49`. A program that calls an API
   gets it as `reference`. No number? The time and the address of the page will do.
2. **Look it up in the Console, page Events.** Paste the number into the search box. An event of yesterday or before: first change
   **Last 24 hours** to a longer period.
3. **Open the event and make sure that it was harmless.** Look at the page, the time and the address it came from. Do they fit what the visitor
   told you? If you do not know who sent it, leave it blocked.
4. **Press "This was a mistake".** Leave everything ticked, and **Only this field on this page** as it is. Choose **90 days**, write down the
   reason, then press **Let it through**.

   ![The window "Blocked by mistake?" with made-up data](../img/salah-blokir-en.webp)

5. **Ask the visitor to try again.** The exception counts within a few seconds. Refused once more? Another check noticed it: look up the new
   reference number and repeat step 4.

A mistake is easy to undo: **Remove** the exception on the page of the site, **Attack protection → Exceptions**, or open **History** and press
**Go back to this version**.

**What stays protected.** In the example of the picture, the teacher's question about SQL gets through. A real SQL injection in the same field, a
script in the same field and the same question on another page are still refused. But that field is looser than before, so do not make
exceptions "just in case".

## While you are still watching

A site in the mode **Watch only** does not refuse attacks, so there is no reference number for them. Your own limits, address lists and closed pages still
refuse visitors. Check before you start to block:

1. **Events**, choose the site and **Recorded only**, period **Last 7 days**.
2. Open those from pages that people really use: sign-in, search, uploads, saving an article, paying. For the harmless ones: **This was a mistake**,
   as above.
3. Use these pages yourself once more, and see whether anything is still recorded.
4. Some days without a new harmless event? Open the site, **Attack protection**, choose **Block**, then **Save and apply**.

If many people complain afterwards, go back to **Watch only**. That counts within a few seconds too.

## There is no button "This was a mistake"

Then it was not the attack inspection that refused the request, but a rule or limit of your own. Change it there:

| Event | What to change |
| --- | --- |
| Too many requests, Too many connections, Upload too large, AI crawler | page of the site, **Limits and bots** |
| Dangerous or disguised file, WebSocket message refused | page of the site, **Attack protection**: **Uploaded files**, or **Messages in WebSockets** |
| Blocked country, VPN or proxy, Tor network, Bad bot, Known attacker | page of the site, **Visitor access**: add the address to **Trusted addresses**. Only a fixed address that you know, such as your office: limits for sign-in attempts no longer apply to it either |
| Closed path | page of the site, **Visitor access → Closed pages** |
| Blocked address | page **Blocked IPs**, or the address lists in **Visitor access** |
| Repeat attacker | page **Blocked IPs → Banned for a while**: press **Let in** in the row of the address. Otherwise it ends by itself, usually after an hour |
| API rule broken, GraphQL query refused, Sign-in token not valid | page of the site, **API** |
| Client certificate missing | page of the site, **HTTPS and certificate** |
| Your own rule | page of the site, **Your own rules** |

- **Was the visitor banned after several refusals?** Once the exception is made, let the address in again under **Blocked IPs**.
- **Is your role "Viewer"?** Then the button is not shown. Ask an Operator.
- **A site from Kubernetes (Ingress, HTTPRoute)?** Note the rule number and the place from the event, then add them under **Kubernetes**, menu in the
  row of the site, **Protection → Exceptions**, or as `rule_exceptions` in a
  [WafPolicy](../../deployment/kubernetes/examples/wafpolicy.yaml).

## Change an exception

On the page of the site, **Attack protection → Exceptions**, press **Edit**. After **Done**, press **Save and apply**.

| What you need | What to fill in |
| --- | --- |
| The address holds a number, such as `/question-bank/7` and `/question-bank/8` | **Page address** `/question-bank`, **Applies to** "This address and below" |
| The same field on many pages | leave **Page address** empty, **Part of the page** "One form field", and its name |
| Only from the office or one partner | **More precise → Visitor address (IP)** |
| Only until some work is done | **How long?** "Until a date of your choice" |

One event can become two rows in the list. Change both.

**After the end date** the rule works again by itself. The Console does not remind you before. If the same request is refused again and is still
harmless, make the exception again from the event.

**The places named in an event:**

| Written | Meaning |
| --- | --- |
| `ARGS:question` | a form field, or the part of the address, with the name `question` |
| `ARGS:json.title` | the value `title` in JSON that was sent |
| `REQUEST_COOKIES:name` | a cookie |
| `REQUEST_HEADERS:name` | a header |
| no place | the rule looks at the request as a whole |

## How strict?

The choice is on the page of the site, **Attack protection → How strict?** Each sign of an attack gives points, and the request is refused when
they reach the limit.

| Level | For | Rules of CRS in use (*paranoia level*) | Limit of points |
| --- | --- | --- | --- |
| **Basic** | old applications that are easily disturbed | 1 | 10: usually takes two signs |
| **Standard** | almost every site, and the first choice | 1 and 2 | 5: one clear sign is enough |
| **Strict** | payment and sensitive data | 1 to 3 | 3: a small suspicion is enough, so plan time for exceptions |

SQL injection or a script that **Deep analysis** confirms is refused at once at every level, without counting points. The question about SQL in the
picture gets through at Basic and is refused at Standard and Strict.

## The wide tools: a last resort

The further down, the more attacks get through as well. Try the exception from the event first.

| Tool | What you lose with it |
| --- | --- |
| **Everything on this page** | that rule, for all fields of that page |
| **For the whole site** | that rule, on all pages |
| **Basic** as the level | the rules of paranoia level 2, and attacks that give only one sign, on the whole site |
| One of the **Attack types** switched off | all rules of that type, for example all database injection |
| **Your own rules → Pages that are not inspected** | the whole attack inspection on that page. Only for a webhook, and fill in **Only for these visitor addresses** |
| **Watch only** for the site | no attack is refused |

**Trusted addresses** do not help here. They are free from limits and country rules, but what they send is still inspected.

## Loose already, without an exception

What is in here is random, so the word lists for SQL and HTML do not look at it. A complete SQL injection or script is still refused, here too.

- **Passwords:** `password`, `passwd`, `pwd`, `pass`, `new_password`, `current_password`, `password_confirmation` and the like.
  A password that has exactly the form of code, such as `x;id` or `'or'1`, is still refused. Ask the person to choose another one, or make an exception for that field.
- **Form tokens:** `_token`, `csrf_token`, `_csrf`, `csrfmiddlewaretoken`, `authenticity_token`, `__RequestVerificationToken`.
- **Session cookies:** `PHPSESSID`, `JSESSIONID`, `SESSION`, `session`, `sessionid`, `connect.sid`, `laravel_session`, names that end in `_session`,
  `remember_web_…`, `ASP.NET_SessionId`, `.AspNetCore.…`, NextAuth and Auth.js, Keycloak, `access_token`, `refresh_token`, `id_token`, `jwt`.
- **The header** `Authorization`.

Your session cookie has another name and is refused now and then? Make the exception from the event. Then remove its **Page address**, because a
cookie is sent to all pages.

**Text pasted from Word, Excel, Google Docs or LibreOffice** gets through as well. Only an attack in it is refused, and a line of program code
or SQL may look like one: make the exception from the event for that field.

**HTML pages and SVG drawings** that are uploaded as the body of a request have to be UTF-8. From Standard on others are refused with rule 10000039,
because a script in them could not be seen.

## Will many people run into it?

Harmless requests of a common application are better repaired in the rules. Report them in
[Issues](https://github.com/lunarachema/aerish-waf/issues/new?template=salah-blokir.yml): rule number, place, and an example of what was sent.
Hide domain names, passwords, cookies and personal data first.
