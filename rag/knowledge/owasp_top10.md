---
source: OWASP Top 10 2021 (https://owasp.org/Top10/)
---
## A03:2021 Injection
<!-- meta: owasp_id=A03:2021; cwe_id=CWE-89; language=any; topic=injection -->
Injection flaws occur when untrusted data is sent to an interpreter (SQL, OS shell, LDAP, template engines) as part of a command or query. Prevention: use safe APIs that avoid the interpreter or provide a parameterised interface; use positive server-side input validation; escape special characters only as a last resort. Never build SQL or shell commands by string concatenation, % formatting or f-strings with user data.

## A02:2021 Cryptographic Failures
<!-- meta: owasp_id=A02:2021; cwe_id=CWE-327; language=any; topic=crypto -->
Use strong, current algorithms. Do not use MD5 or SHA-1 for passwords or signatures. Store passwords with adaptive salted hashing (Argon2, scrypt, bcrypt, PBKDF2). Always verify TLS certificates; never disable verification in production.

## A08:2021 Software and Data Integrity Failures
<!-- meta: owasp_id=A08:2021; cwe_id=CWE-502; language=any; topic=deserialization -->
Insecure deserialisation of untrusted data (pickle, marshal, yaml.load with unsafe loaders) can lead to remote code execution. Use data-only formats such as JSON, verify integrity with signatures, and never deserialise data from untrusted sources with object-constructing serialisers.

## A07:2021 Identification and Authentication Failures
<!-- meta: owasp_id=A07:2021; cwe_id=CWE-798; language=any; topic=secrets -->
Hard-coded credentials, default passwords and keys committed to repositories are a leading cause of breaches. Store secrets in a vault (Azure Key Vault), inject them at runtime through managed identity or environment variables, and rotate any secret that was ever committed.

## A06:2021 Vulnerable and Outdated Components
<!-- meta: owasp_id=A06:2021; cwe_id=CWE-1395; language=any; topic=dependencies -->
Applications that use components with known vulnerabilities inherit those vulnerabilities. Maintain an inventory of dependencies, pin versions, monitor CVE feeds (pip-audit, OSV) and upgrade to fixed versions promptly.

## A05:2021 Security Misconfiguration
<!-- meta: owasp_id=A05:2021; cwe_id=CWE-489; language=any; topic=misconfiguration -->
Debug mode, verbose error pages, default accounts and unnecessary features must be disabled in production. Flask/Django debug mode exposes an interactive debugger that allows code execution.
