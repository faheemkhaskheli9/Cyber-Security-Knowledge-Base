# Contributing

## Adding or editing a KB file
1. Put it in the matching `kb/NN-area/` folder, one topic per file, kebab-case name. Start from [templates/kb-topic.md](templates/kb-topic.md) (the web app\'s **+ New** does this).
2. Use this structure (required headings):
   ```
   # Title
   ## What
   ## Why it matters
   ## Attacks
   ## Defenses
   ## How to verify
   ## References
   ```
3. Keep it actionable: concrete settings, commands and checks over prose. Link authoritative sources (OWASP, NIST, MITRE, CIS, CISA, vendor docs).
4. Add new terms to `kb/11-reference/glossary.md`, list the file in `README.md`, and add a question a reader might ask to `search_eval.json`.
5. Run `python3 kb.py index` and commit the `INDEX.md`, `llms.txt` and `index.json` it regenerates; CI fails when they are out of date.

## Operational guidance
- Distinguish technical severity, exploitation probability and business risk; explain the limits of scores and feeds.
- Label example deadlines as examples, and include ownership, verification evidence and exception expiry where relevant.
- Link related KB topics with paths relative to the current file. Keep sensitive finding evidence in an approved tracker; use [the finding template](templates/vulnerability-finding.md) as a starting point.

## Rules
- **No real secrets, client data, or weaponized exploits.** Use placeholders like `EXAMPLE_KEY`.
- Offensive content must state it is for authorized testing only and pair each technique with its defense and detection.
- Prefer secure defaults in every example (parameterized queries, TLS on, least privilege, pinned versions).

## Checks
CI runs, and you should run before pushing:
- `for f in scripts/*.sh; do bash -n "$f"; done` and `scripts/check-kb.sh` (required headings, source links, internal paths, current index files);
- `scripts/test-audit-patterns.sh` (tests of `scripts/audit.sh`) and `scripts/audit.sh .`;
- `python3 test_kb.py` (search, index and export; `-v` shows what each question in `search_eval.json` returned);
- `python3 webapp/test_server.py`.

CodeQL (`.github/workflows/codeql.yml`) and gitleaks (`.github/workflows/gitleaks.yml`) also run on every push. Workflow actions are pinned to commit SHAs, and Dependabot keeps them current. Dependabot only updates `.github/workflows/`, so after merging an Action bump run `scripts/sync-template-pins.sh` to copy the new pins into `templates/*.yml` (CI warns while they differ).
