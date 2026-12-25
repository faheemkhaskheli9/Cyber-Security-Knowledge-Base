#!/usr/bin/env bash
# Regression tests for scripts/audit.sh: its patterns, result statuses, exit codes and JSON report.
# Uses synthetic projects and stub scanners in a temporary directory; needs git and python3, no network.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
pattern="$(grep '^check "pickle/yaml.load unsafe deserialization"' "$ROOT/scripts/audit.sh" | sed -E "s/^[^']*'([^']*)'.*$/\1/")"
[ -n "$pattern" ] || { echo "missing deserialization scan"; exit 1; }
for sample in 'pickle.load(file)' 'pickle.loads(payload)' 'yaml.load(payload)' 'yaml.unsafe_load(payload)'; do
  printf '%s\n' "$sample" | grep -Eq "$pattern" || { echo "missed: $sample"; exit 1; }
done
for sample in 'yaml.safe_load(payload)' 'json.loads(payload)' 'pickle.dumps(payload)'; do
  if printf '%s\n' "$sample" | grep -Eq "$pattern"; then echo "false positive: $sample"; exit 1; fi
done
echo "[ok] deserialization audit patterns"

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
PY="$(command -v python3)"; HOST_PATH="$PATH"
# A PATH with only the base tools, so that scanners installed on the host do not change the results.
mkdir "$T/base" "$T/stubs"
for tool in bash sh env grep sed awk tr cut head cat cp rm mktemp find git timeout sleep; do ln -s "$(command -v "$tool")" "$T/base/$tool"; done
fail(){ echo "[x] $case_name: $*"; sed 's/^/    | /' "$T/text"; exit 1; }
# audit EXPECTED_EXIT ARGS...: text in $T/text, JSON in $T/report.json
audit(){
  local want="$1" rc=0; shift
  PATH="$T/stubs:$T/base" bash "$ROOT/scripts/audit.sh" --json "$T/report.json" "$@" "$T/project" > "$T/text" 2>&1 || rc=$?
  [ "$rc" -eq "$want" ] || fail "exit status $rc, expected $want"
}
# field CHECK_ID KEY: one value of a check; without KEY, of the report itself
field(){ "$PY" -I - "$T/report.json" "$@" <<'PYEOF'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["schema_version"] == "1.0"
print(report[sys.argv[2]] if len(sys.argv) == 3 else next((c[sys.argv[3]] for c in report["checks"] if c["check_id"] == sys.argv[2]), "absent"))
PYEOF
}
expect(){ local got; got="$(field "${@:2}")"; [ "$got" = "$1" ] || fail "${*:2} is '$got', expected '$1'"; }
stub(){ printf '#!/bin/sh\n[ "$1" = "--version" ] && { echo "%s 9.8.7"; exit 0; }\n%s\n' "$1" "$2" > "$T/stubs/$1"; chmod +x "$T/stubs/$1"; }
project(){ # a project without findings
  case_name="$1"; rm -rf "$T/project" "$T/stubs"; mkdir -p "$T/project/.github/workflows" "$T/stubs"
  cd "$T/project"; git init -q .
  echo policy > SECURITY.md; echo .env > .gitignore; echo 'version: 2' > .github/dependabot.yml
  printf 'permissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: github/codeql-action/init@%040d # v1\n' 1 > .github/workflows/codeql.yml
  printf 'FROM python:3.13 AS build\nFROM build\nUSER app\n' > Dockerfile
}

project "clean project"
audit 0 --ci
expect clean result; expect skipped scanner.gitleaks status; expect pass docker.user status
expect "not installed" scanner.gitleaks limitations
audit 2 --ci --require-scanners; expect incomplete result

project "findings are counted, also outside pipelines"
echo 'eval(x)' > app.py; echo x > server.key; git add -f server.key
printf 'FROM python\nUSER app\nUSER root\n' > Dockerfile
printf 'on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n' > .github/workflows/ci.yml
audit 0; expect findings result; expect 7 findings
audit 1 --ci
expect "['server.key']" secrets.tracked-files evidence; expect "['./app.py:1']" code.eval evidence
expect "['./Dockerfile: final USER is root']" docker.user evidence; expect "['./Dockerfile:1']" docker.unpinned-base evidence
expect "['.github/workflows/ci.yml:5']" ci.unpinned-action evidence; expect finding ci.pull-request-target status
expect finding ci.permissions status
audit 1 --ci --ignore code.eval; expect 6 findings; expect skipped code.eval status

project "secret values and hostile file names are not printed"
secret="AKIA$(printf 'EXAMPLE%.0s' 1 2 | cut -c1-14)XY"   # synthetic, built here so that no scanner sees one in this file
printf 'k = "%s"\n' "$secret" > "$(printf 'a\n::error::x\033[31m".py')"
audit 1 --ci; expect 1 findings
if grep -q "$secret" "$T/text" "$T/report.json"; then fail "secret printed"; fi
if grep -qE "^[[:space:]]*::|$(printf '\033')" "$T/text"; then fail "file name not sanitized"; fi

project "scanner results"
echo '{}' > package.json; echo x > requirements.txt
stub npm 'echo "{\"auditReportVersion\": 2}"; echo TOPSECRET; exit 1'
stub pip-audit 'echo "connection error" >&2; exit 1'
stub trivy 'exit 0'
stub gitleaks 'echo TOPSECRET; echo TOPSECRET >&2; exit 10'
audit 1 --ci
expect skipped scanner.npm-audit status; expect skipped scanner.trivy status; expect False network_allowed
expect finding scanner.gitleaks status; expect 10 scanner.gitleaks tool_exit_status; expect 9.8.7 scanner.gitleaks tool_version
audit 1 --ci --network
expect finding scanner.npm-audit status; expect failed scanner.pip-audit status; expect 1 scanner.pip-audit tool_exit_status
expect pass scanner.trivy status; expect 2 findings; expect 1 incomplete
if grep -q TOPSECRET "$T/text" "$T/report.json"; then fail "scanner output printed"; fi

project "scanner failure and timeout are not clean"
stub gitleaks 'exit 1'; audit 2 --ci; expect failed scanner.gitleaks status; expect incomplete result; audit 0
stub gitleaks 'sleep 20'; audit 2 --ci --timeout 1; expect 124 scanner.gitleaks tool_exit_status

project "unresolved Docker user is partial"
printf 'FROM python:3.13\nARG U\nUSER $U\n' > Dockerfile; audit 2 --ci; expect partial docker.user status
printf 'FROM python:3.13\n' > Dockerfile; audit 1 --ci; expect finding docker.user status

project "usage errors and JSON on stdout"
audit 3 --no-such-option; audit 3 --timeout x
PATH="$T/base" bash "$ROOT/scripts/audit.sh" --json - "$T/project" 2>/dev/null | PATH="$HOST_PATH" "$PY" -I -c 'import json,sys; assert json.load(sys.stdin)["mode"] == "advisory"' || fail "stdout is not JSON"
echo "[ok] audit statuses, exit codes and JSON report"
