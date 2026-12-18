---
source: MITRE CWE (https://cwe.mitre.org/)
---
## CWE-89 SQL Injection
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021; severity_hint=critical; topic=sql-injection -->
Improper neutralisation of special elements used in an SQL command. An attacker can modify the query to read or modify data or bypass authentication. Mitigation: parameterised queries / prepared statements, ORM query builders, least-privilege database accounts.

## CWE-78 OS Command Injection
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021; severity_hint=critical; topic=command-injection -->
The product constructs an OS command using externally influenced input without neutralising shell metacharacters. Mitigation: avoid the shell; pass argument lists to subprocess without shell=True; validate input against an allow-list.

## CWE-798 Use of Hard-coded Credentials
<!-- meta: cwe_id=CWE-798; owasp_id=A07:2021; severity_hint=critical; topic=secrets -->
The product contains hard-coded credentials such as a password or cryptographic key. Mitigation: store credentials outside code in a secrets manager; rotate exposed credentials.

## CWE-502 Deserialization of Untrusted Data
<!-- meta: cwe_id=CWE-502; owasp_id=A08:2021; severity_hint=critical; topic=deserialization -->
Deserialising untrusted data without verification can create arbitrary objects and execute code (Python pickle, yaml.load). Mitigation: use JSON, yaml.safe_load, and sign serialised payloads.

## CWE-327 Use of a Broken or Risky Cryptographic Algorithm
<!-- meta: cwe_id=CWE-327; owasp_id=A02:2021; severity_hint=major; topic=crypto -->
MD5 and SHA-1 are collision-prone and too fast for password storage. Mitigation: SHA-256 or better for integrity; Argon2id, scrypt or bcrypt for passwords.

## CWE-193 Off-by-one Error
<!-- meta: cwe_id=CWE-193; severity_hint=major; topic=bug -->
A product calculates or uses an incorrect maximum or minimum value that is 1 more or 1 less than the correct value, e.g. range(len(x) + 1) indexing x. Results in IndexError or out-of-bounds access.

## CWE-476 NULL Pointer Dereference
<!-- meta: cwe_id=CWE-476; severity_hint=major; topic=bug -->
In Python, dereferencing a value that may be None (dict.get, re.match) raises AttributeError or TypeError. Check for None before use.

## CWE-772 Missing Release of Resource after Effective Lifetime
<!-- meta: cwe_id=CWE-772; severity_hint=major; topic=bug -->
File handles, sockets or connections that are never closed leak resources. In Python use context managers (with open(...) as f).

## CWE-396 Declaration of Catch for Generic Exception
<!-- meta: cwe_id=CWE-396; severity_hint=minor; topic=error-handling -->
Catching all exceptions (bare except) hides failures and makes debugging difficult. Catch specific exceptions and log them.

## CWE-295 Improper Certificate Validation
<!-- meta: cwe_id=CWE-295; owasp_id=A02:2021; severity_hint=major; topic=tls -->
Disabling certificate verification (verify=False) allows man-in-the-middle attacks.

## CWE-95 Eval Injection
<!-- meta: cwe_id=CWE-95; owasp_id=A03:2021; severity_hint=critical; topic=code-injection -->
Passing untrusted input to eval or exec executes arbitrary code. Use ast.literal_eval or explicit parsing.

## CWE-79 Cross-site Scripting
<!-- meta: cwe_id=CWE-79; owasp_id=A03:2021; severity_hint=major; topic=xss; language=javascript -->
Writing untrusted data into innerHTML or templates without encoding allows script injection. Use textContent or a sanitiser.
