---
source: CodeGuardian Remediation Patterns
---
## Fix SQL injection (before/after)
<!-- meta: cwe_id=CWE-89; language=python; topic=remediation -->
Before: cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
After: cursor.execute("SELECT * FROM users WHERE name = ?", (name,))

## Fix command injection (before/after)
<!-- meta: cwe_id=CWE-78; language=python; topic=remediation -->
Before: os.system("ping -c 1 " + host)
After: subprocess.run(["ping", "-c", "1", host], check=True)

## Fix insecure deserialization (before/after)
<!-- meta: cwe_id=CWE-502; language=python; topic=remediation -->
Before: pickle.loads(blob)
After: json.loads(blob) with an HMAC signature check on the payload

## Fix weak password hashing (before/after)
<!-- meta: cwe_id=CWE-327; language=python; topic=remediation -->
Before: hashlib.md5(password.encode()).hexdigest()
After: hashlib.scrypt(password.encode(), salt=os.urandom(16), n=2**14, r=8, p=1)
