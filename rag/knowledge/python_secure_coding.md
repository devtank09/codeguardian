---
source: Python Secure Coding Guide (OWASP Cheat Sheet Series)
---
## Building SQL queries safely in Python
<!-- meta: language=python; cwe_id=CWE-89; topic=sql-injection -->
Use DB-API placeholders: cursor.execute("SELECT * FROM users WHERE name = ?", (name,)) for sqlite3 or %s for psycopg. Never use f-strings, % or + to insert values into SQL. SQLAlchemy text() must use bound parameters.

## Running subprocesses safely
<!-- meta: language=python; cwe_id=CWE-78; topic=command-injection -->
Use subprocess.run([...], check=True) with a list of arguments and shell=False (default). Avoid os.system and os.popen. If a shell is unavoidable, use shlex.quote on every argument.

## Handling secrets in Python
<!-- meta: language=python; cwe_id=CWE-798; topic=secrets -->
Read secrets with os.environ or azure-keyvault-secrets using DefaultAzureCredential. Never commit .env files; add them to .gitignore.

## Password hashing in Python
<!-- meta: language=python; cwe_id=CWE-327; topic=crypto -->
Use argon2-cffi, bcrypt or hashlib.scrypt with a random salt. hashlib.md5/sha1 must not be used for passwords.

## Resource management and error handling
<!-- meta: language=python; cwe_id=CWE-772; topic=bug -->
Always open files with "with". Catch specific exceptions, log with context, and never silence errors with except: pass. Avoid mutable default arguments.
