# SQL Injection and the Injection Family

## What
Injection happens when untrusted input is mixed into a command or query and the interpreter reads part of it as instructions instead of data. SQL injection is the best-known case; the same flaw appears with OS shells, NoSQL queries, LDAP filters, XPath, XML parsers, template engines, expression languages and log or header lines. Script injection into the browser is covered in `kb/03-application/cross-site-scripting.md`, and prompt injection in `kb/10-emerging/ai-llm-security.md`.

## Why it matters
- One injectable parameter can expose a whole database, and with an over-privileged account it can lead to file access or command execution on the server.
- Command, template and expression injection usually mean remote code execution directly.
- The fix is well understood: keep code and data apart. Every remaining case is a place where someone built a string.

## Attacks
*How attackers abuse injection, for authorized testing only. Each item lists the defense.*

| Attack | How it works | Defense |
|--------|--------------|---------|
| SQL injection | Quotes or operators in input change the query; results appear directly, in errors, or as true/false or timing differences | Bound parameters |
| Second-order SQL injection | A value is stored safely, then concatenated into a later query | Bind stored data too; no "trusted because it is ours" |
| ORM and query-builder misuse | Raw fragments, dynamic column names or sort order | Allowlist identifiers; ban raw calls in review |
| OS command injection | Input reaches a shell and adds another command | No shell; call the API or pass an argument list |
| Argument injection | No shell, but the value begins with `-` and becomes an option | Validate; put `--` before positional values |
| NoSQL injection | JSON such as `{"$ne": null}` replaces a string with an operator | Enforce types by schema; reject operator keys; no server-side JavaScript |
| LDAP and XPath injection | Filter metacharacters widen a search or bypass a login | Escape with the library function; bind variables where offered |
| XML external entities (XXE) | A parser resolves an entity to a local file or an internal URL | Disable DTDs and external entities |
| Template and expression injection | User text is compiled as a template | Pass input as template data, never as the template source |
| CRLF and log injection | Newlines forge headers or log lines | Use framework header APIs; structured logs that encode values |

## Defenses
### 1. Parameterize every query
```python
# Bad: the value becomes part of the SQL text
cur.execute(f"SELECT id FROM users WHERE email = '{email}'")

# Good: the driver sends the value separately
cur.execute("SELECT id FROM users WHERE email = %s", (email,))
```
Stored procedures are safe only if they do not build dynamic SQL themselves. Escaping by hand is a last resort: it depends on the database, the encoding and never forgetting once.

### 2. Allowlist what cannot be bound
Table names, column names and sort direction cannot be parameters. Map user choices to constants:
```python
SORT = {"newest": "created_at DESC", "name": "name ASC"}
order = SORT.get(request_sort, SORT["newest"])
```

### 3. Avoid the shell
```python
import subprocess
subprocess.run(["convert", "--", src_path, dst_path], check=True, timeout=30)  # list, no shell=True
```
Check that the program supports `--`. Better still, use a library in place of the external program.

### 4. Validate types and shape at the edge
Check type, length, range and format against a schema before use. Validation shrinks the attack surface and stops operator objects in JSON, but it does not replace parameterization: `O'Brien` is a valid name.

### 5. Harden parsers and engines
- Turn off DTD processing, external entities and XInclude in each XML parser you use, including ones inside document libraries.
- Keep user text out of template source. If users must write templates, use a logic-less or sandboxed engine in an isolated process.
- Disable database features you do not need, such as command execution, file read and server-side JavaScript.

### 6. Limit what a hit is worth
- The application account gets only the tables and verbs it needs; no owner, superuser or file rights (`kb/04-cloud-infra/database-security.md`).
- Separate accounts for migrations, reporting and the application.
- Generic error pages outside, detailed errors in logs only.
- A WAF rule buys time during an emergency; it is not the fix.

## How to verify
- Grep and SAST for string building near `execute`, `query`, `system`, `exec`, `eval`, `render_template_string`, `$where` and raw ORM calls (Semgrep and CodeQL have rules).
- Integration-test each search and filter endpoint with `'`, `"`, `;`, `*`, `)` and an object where a string is expected. Expect the same result as for any other unknown value, never a 500.
- With written authorization, run sqlmap or a DAST scanner against a test environment with test data.
- Parse a document that declares an external entity in a unit test and assert that the parser refuses it.
- Detection: alert on SQL syntax errors from the application account, unusually large result sets, and web server processes that start a shell.

## References
- OWASP cheat sheets: [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) · [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html) · [OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html) · [Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [LDAP Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html) · [NoSQL Security](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html) · [XXE Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- See also `kb/03-application/owasp-top10.md`, `kb/03-application/insecure-deserialization.md`, `kb/04-cloud-infra/database-security.md`, `kb/06-secure-sdlc/secure-code-review.md`
