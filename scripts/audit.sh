#!/usr/bin/env bash
# Quick local security audit of a project. Heuristic: a clean run is not proof of security.
#
# Usage: scripts/audit.sh [options] [project-path]
#   --ci                 policy mode: exit 1 on findings, 2 if a check failed or was incomplete
#   --json FILE          also write a versioned JSON report ("-" = stdout, text then goes to stderr)
#   --network            allow scanners that contact the internet and send it package names
#                        (npm audit, pip-audit, trivy)
#   --require-scanners   treat a skipped dependency or secret scanner as incomplete
#   --ignore CHECK_ID    leave a check out, reported as skipped (repeatable)
#   --timeout SECONDS    limit per scanner (default 300)
#
# Exit status: advisory mode (default) is 0 whenever the audit ran; 3 is wrong usage.
# Matched source lines, secret values and raw scanner output are never printed.
set -u

SCHEMA_VERSION="1.0"
ci=0 json="" network=0 require=0 limit=300 ignore=" " P=""
usage(){ echo "audit.sh: $1 (see the header of this script)" >&2; exit 3; }
while [ $# -gt 0 ]; do
  case "$1" in
    --ci) ci=1 ;;
    --json) [ $# -ge 2 ] || usage "--json needs a file"; json="$2"; shift ;;
    --network) network=1 ;;
    --require-scanners) require=1 ;;
    --ignore) [ $# -ge 2 ] || usage "--ignore needs a check id"; ignore="$ignore$2 "; shift ;;
    --timeout) case "${2:-}" in ''|*[!0-9]*) usage "--timeout needs seconds" ;; esac; limit="$2"; shift ;;
    -h|--help) sed -n '2,/^set -u/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    -*) usage "unknown option" ;;
    *) [ -z "$P" ] || usage "more than one path"; P="$1" ;;
  esac
  shift
done
case "$json" in ""|-|/*) ;; *) json="$PWD/$json" ;; esac
cd -- "${P:-.}" 2>/dev/null || usage "cannot open the project path"
tmp="$(mktemp -d)" || exit 3
trap 'rm -rf "$tmp"' EXIT
exec 3>&1; [ "$json" = "-" ] && exec 1>&2   # fd 3 is the real stdout

issues=0 skipped=0 incomplete=0 records=""
EXCLUDE=(--exclude-dir=.git --exclude-dir=node_modules --exclude-dir=venv --exclude-dir=.venv --exclude-dir=dist --exclude-dir=build)
SCOPE="project files except .git, node_modules, venv, .venv, dist and build"

clean(){ LC_ALL=C tr '\n' ' ' | LC_ALL=C sed 's/[^ -~]/?/g'; }   # file names are untrusted: no control or non-ASCII bytes
quote(){ printf '"%s"' "$(printf '%s' "$1" | clean | sed 's/\\/\\\\/g; s/"/\\"/g')"; }

# record ID STATUS SCOPE LABEL [LIMITATION] [TOOL] [TOOL_VERSION] [TOOL_EXIT] ; evidence is read from $tmp/evidence.
# STATUS: pass, finding, skipped (not run), failed (ran, no usable result), partial (no finding, part of the scope unread).
record(){
  local id="$1" status="$2" scope="$3" label="$4" limitation="${5:-}" tool="${6:-audit.sh}" version="${7:-}" code="${8:-null}"
  local evidence="" line mark
  case "$status" in
    pass) mark="[ok]" ;;
    finding) mark="[!]"; issues=$((issues+1)) ;;
    skipped) mark="[skipped]"; skipped=$((skipped+1)) ;;
    failed) mark="[failed]"; incomplete=$((incomplete+1)) ;;
    partial) mark="[partial]"; incomplete=$((incomplete+1)) ;;
  esac
  echo "$mark $label${limitation:+ ($limitation)}"
  if [ -s "$tmp/evidence" ]; then
    while IFS= read -r line; do
      echo "    - $line"
      evidence="$evidence${evidence:+, }$(quote "$line")"
    done < "$tmp/evidence"
  fi
  : > "$tmp/evidence"
  records="$records${records:+,
}    {\"check_id\": $(quote "$id"), \"status\": \"$status\", \"title\": $(quote "$label"), \"scope\": $(quote "$scope"), \"tool\": $(quote "$tool"), \"tool_version\": $([ -n "$version" ] && quote "$version" || echo null), \"tool_exit_status\": $code, \"evidence\": [$evidence], \"limitations\": $([ -n "$limitation" ] && quote "$limitation" || echo null)}"
}
ignored(){ case "$ignore" in *" $1 "*) record "$1" skipped "" "$1" "left out with --ignore"; return 0 ;; esac; return 1; }

# scan ID LABEL PATTERN MAX [grep options]: names the files and first line that match, never the line itself.
scan(){
  local id="$1" label="$2" pattern="$3" max="$4" rc file total=0 note="" n
  shift 4
  ignored "$id" && return
  grep -rIlE --null "${EXCLUDE[@]}" "$@" -e "$pattern" . > "$tmp/files" 2>/dev/null; rc=$?
  while IFS= read -r -d '' file; do
    total=$((total+1))
    [ "$total" -le "$max" ] || continue
    n="$(grep -nE -m1 -e "$pattern" -- "$file" 2>/dev/null | cut -d: -f1 | head -1)"
    printf '%s:%s\n' "$(printf '%s' "$file" | clean)" "$n" >> "$tmp/evidence"
  done < "$tmp/files"
  [ "$rc" -ge 2 ] && note="some files could not be read"
  if [ "$total" -gt 0 ]; then
    [ "$rc" -ge 2 ] && incomplete=$((incomplete+1))
    [ "$total" -gt "$max" ] && note="${note:+$note; }$max of $total files listed"
    record "$id" finding "$SCOPE" "$label" "${note:+$note; }file and first line only"
  elif [ "$rc" -ge 2 ]; then record "$id" partial "$SCOPE" "$label" "$note"
  else record "$id" pass "$SCOPE" "$label: no match"
  fi
}
check(){ scan "$3" "$1" "$2" 5 --include='*.py' --include='*.js' --include='*.ts' --include='*.php' --include='*.java' --include='*.go' --include='*.rb'; }

: > "$tmp/evidence"
echo "== Secrets (pattern scan; values not printed) =="
pat='AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{32,}|AIza[0-9A-Za-z_-]{35}|(password|passwd|secret|api[_-]?key|token)[\"'"'"' ]*[:=][\"'"'"' ]*[A-Za-z0-9/+_-]{12,}'
scan secrets.pattern "possible secrets" "$pat" 20
if ! ignored secrets.tracked-files; then
  if git ls-files -z > "$tmp/files" 2>/dev/null; then
    while IFS= read -r -d '' f; do
      case "$f" in *example*) continue ;; esac
      case "${f##*/}" in .env|*.pem|id_rsa|id_ed25519|id_ecdsa|*.p12|*.pfx|*.key) printf '%s\n' "$(printf '%s' "$f" | clean)" >> "$tmp/evidence" ;; esac
    done < "$tmp/files"
    if [ -s "$tmp/evidence" ]; then record secrets.tracked-files finding "files tracked by git" "sensitive files tracked by git" "judged by name; git history is not checked"
    else record secrets.tracked-files pass "files tracked by git" "no sensitive file names tracked by git" "git history is not checked"; fi
  else record secrets.tracked-files skipped "files tracked by git" "sensitive files tracked by git" "not a git repository, or git is not installed"; fi
fi

echo "== Baseline files =="
baseline(){ # ID LABEL ; status of the previous command
  local rc=$?
  ignored "$1" && return
  if [ "$rc" -eq 0 ]; then record "$1" pass "project root" "$2"; else record "$1" finding "project root" "missing: $2"; fi
}
[ -f SECURITY.md ] || [ -f .github/SECURITY.md ]; baseline baseline.security-policy "SECURITY.md"
[ -f .github/dependabot.yml ] || [ -f .github/dependabot.yaml ]; baseline baseline.dependabot ".github/dependabot.yml"
grep -qsi 'codeql-action' .github/workflows/*.y*ml; baseline baseline.codeql "CodeQL workflow"
grep -qsE '^/?\.env' .gitignore; baseline baseline.env-ignored ".env in .gitignore"

echo "== Risky code patterns =="
check "eval/exec on dynamic input" '(^|[^a-zA-Z_.])(eval|exec)\(' code.eval
check "shell=True / os.system / child_process.exec" 'shell=True|os\.system\(|child_process.*exec\(' code.shell
# GNU grep -E does not support lookaheads; flag yaml.load for manual Loader review.
check "pickle/yaml.load unsafe deserialization" 'pickle\.loads?\(|yaml\.(load|unsafe_load)\(' code.deserialization
check "weak hash MD5/SHA1" '(md5|sha1)\(' code.weak-hash
check "SQL string building" '(SELECT|INSERT|UPDATE|DELETE).*(\+|%s|\$\{|f")' code.sql-string
check "TLS verification disabled" 'verify=False|rejectUnauthorized: *false|InsecureSkipVerify' code.tls-verify
check "innerHTML / dangerouslySetInnerHTML" 'innerHTML *=|dangerouslySetInnerHTML' code.inner-html
check "Math.random / random for security" 'Math\.random\(\)' code.weak-random

echo "== Docker / CI =="
find . \( -name .git -o -name node_modules -o -name venv -o -name .venv -o -name dist -o -name build \) -prune -o \
  -type f \( -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' \) -print0 > "$tmp/dockerfiles" 2>/dev/null
dockerfiles=0; unresolved=0; : > "$tmp/unpinned"
while IFS= read -r -d '' f; do
  dockerfiles=$((dockerfiles+1)); name="$(printf '%s' "$f" | clean)"
  user="$(awk 'toupper($1)=="FROM"{u=""} toupper($1)=="USER"{u=$2} END{print u}' "$f" | tr -d "\"'\r")"
  case "$user" in
    "") printf '%s: no USER in the final stage (the base image may set one)\n' "$name" >> "$tmp/evidence" ;;
    root|root:*|0|0:*) printf '%s: final USER is root\n' "$name" >> "$tmp/evidence" ;;
    *\$*) unresolved=1 ;;
  esac
  awk -v name="$name" 'toupper($1)=="FROM"{i=2; while($i ~ /^--/)i++; img=$i; sub(/\r$/,"",img)
      if(tolower(img)!="scratch" && !(tolower(img) in stage) && img !~ /@sha256:/ && (img !~ /:[^\/]*$/ || img ~ /:latest$/)) print name ":" NR
      if(toupper($(i+1))=="AS"){s=tolower($(i+2)); sub(/\r$/,"",s); stage[s]=1}}' "$f" >> "$tmp/unpinned"
done < "$tmp/dockerfiles"
limits="static reading of USER; not proof that the container runs as non-root, because the entrypoint, base image or runtime flags can change it"
cp "$tmp/evidence" "$tmp/users"; : > "$tmp/evidence"
if [ "$dockerfiles" -eq 0 ]; then record docker.user skipped "Dockerfiles" "Docker checks" "no Dockerfile"
else
  if ! ignored docker.user; then
    cp "$tmp/users" "$tmp/evidence"
    if [ -s "$tmp/evidence" ]; then record docker.user finding "Dockerfiles" "Dockerfile runs as root" "$limits"
    elif [ "$unresolved" -eq 1 ]; then record docker.user partial "Dockerfiles" "Dockerfile USER is a variable" "$limits"
    else record docker.user pass "Dockerfiles" "Dockerfile sets a non-root USER" "$limits"; fi
  fi
  if ! ignored docker.unpinned-base; then
    cp "$tmp/unpinned" "$tmp/evidence"
    if [ -s "$tmp/evidence" ]; then record docker.unpinned-base finding "Dockerfiles" "Dockerfile base image without a version tag or digest"
    else record docker.unpinned-base pass "Dockerfiles" "Dockerfile base images have a tag or digest" "a tag can move; only a digest is fixed"; fi
  fi
fi
workflow(){ # ID LABEL AWK_PROGRAM (prints a line number per hit)
  local f n any=0
  ignored "$1" && return
  for f in .github/workflows/*.y*ml; do
    [ -f "$f" ] || continue
    any=1
    for n in $(awk "$3" "$f"); do printf '%s:%s\n' "$(printf '%s' "$f" | clean)" "$n" >> "$tmp/evidence"; done
  done
  if [ "$any" -eq 0 ]; then record "$1" skipped "GitHub Actions workflows" "$2" "no workflows"
  elif [ -s "$tmp/evidence" ]; then record "$1" finding "GitHub Actions workflows" "$2"
  else record "$1" pass "GitHub Actions workflows" "$2: none"; fi
}
workflow ci.permissions "workflow without a top-level permissions block" '/^permissions:/{p=1} END{if(!p)print 1}'
workflow ci.unpinned-action "action not pinned to a full commit SHA" \
  '/^[ \t]*(-[ \t]+)?uses:/{r=$0; sub(/^[ \t]*(-[ \t]+)?uses:[ \t]*/,"",r); gsub(/["\047\r]/,"",r); sub(/[ \t].*/,"",r); if(r !~ /^(\.|docker:)/ && !(r ~ /@[0-9a-f]+$/ && length(r)-index(r,"@")==40))print NR}'
workflow ci.pull-request-target "pull_request_target (review carefully)" '!/^[ \t]*#/ && /pull_request_target/{print NR}'

echo "== Scanners =="
# scanner ID TOOL SCOPE FINDING_EXIT RESULT_PATTERN LIMITATION COMMAND... : FINDING_EXIT is the status that means "found something";
# it counts only if the output also matches RESULT_PATTERN (for tools that use one status for findings and errors).
scanner(){
  local id="$1" tool="$2" scope="$3" found="$4" result="$5" limitation="$6" rc version
  shift 6
  version="$("$tool" --version 2>/dev/null | head -1 | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)"
  if command -v timeout >/dev/null; then timeout "$limit" "$@" > "$tmp/out" 2>/dev/null < /dev/null; rc=$?
  else "$@" > "$tmp/out" 2>/dev/null < /dev/null; rc=$?; limitation="$limitation; no time limit, timeout is not installed"; fi
  if [ "$rc" -eq 0 ]; then record "$id" pass "$scope" "$tool: nothing reported" "$limitation" "$tool" "$version" "$rc"
  elif [ "$rc" -eq "$found" ] && { [ -z "$result" ] || grep -qE "$result" "$tmp/out"; }; then
    record "$id" finding "$scope" "$tool reported findings; run it yourself for details" "$limitation" "$tool" "$version" "$rc"
  elif [ "$rc" -eq 124 ]; then record "$id" failed "$scope" "$tool stopped after $limit seconds" "$limitation" "$tool" "$version" "$rc"
  else record "$id" failed "$scope" "$tool failed with exit status $rc" "$limitation" "$tool" "$version" "$rc"; fi
  : > "$tmp/out"
}
runnable(){ # ID TOOL SCOPE NEEDS_NETWORK
  ignored "$1" && return 1
  local why=""
  if ! command -v "$2" >/dev/null; then why="not installed"
  elif [ "$4" -eq 1 ] && [ "$network" -eq 0 ]; then why="needs the internet, allow it with --network"; fi
  [ -z "$why" ] && return 0
  record "$1" skipped "$3" "$2" "$why" "$2"
  [ "$require" -eq 1 ] && incomplete=$((incomplete+1))
  return 1
}
if [ -f package.json ] && runnable scanner.npm-audit npm "npm dependencies" 1; then
  scanner scanner.npm-audit npm "npm production dependencies" 1 '"auditReportVersion"' "known vulnerabilities only; follows the project's .npmrc" \
    npm audit --omit=dev --json
fi
if [ -f requirements.txt ] && runnable scanner.pip-audit pip-audit "requirements.txt" 1; then
  scanner scanner.pip-audit pip-audit "requirements.txt" 1 '"dependencies"' "known vulnerabilities only; resolving can build source packages" \
    pip-audit -r requirements.txt -f json --progress-spinner off
fi
if runnable scanner.trivy trivy "project files" 1; then
  scanner scanner.trivy trivy "project files, HIGH and CRITICAL" 10 '' "follows the project's trivy.yaml and .trivyignore" \
    trivy fs --quiet --severity HIGH,CRITICAL --exit-code 10 .
fi
if runnable scanner.gitleaks gitleaks "git history" 0; then
  if git rev-parse --git-dir >/dev/null 2>&1; then
    scanner scanner.gitleaks gitleaks "git history" 10 '' "follows the project's .gitleaks.toml and .gitleaksignore; a shallow clone hides older commits" \
      gitleaks detect --no-banner --redact --exit-code 10
  else record scanner.gitleaks skipped "git history" gitleaks "not a git repository" gitleaks; fi
fi

if [ "$issues" -gt 0 ]; then result=findings; elif [ "$incomplete" -gt 0 ]; then result=incomplete; else result=clean; fi
code=0
if [ "$ci" -eq 1 ]; then case "$result" in findings) code=1 ;; incomplete) code=2 ;; esac; fi
echo; echo "Findings: $issues, skipped: $skipped, failed or incomplete: $incomplete (heuristic; manual review still required)"
if [ -n "$json" ]; then
  report="{
  \"schema_version\": \"$SCHEMA_VERSION\",
  \"mode\": \"$([ "$ci" -eq 1 ] && echo ci || echo advisory)\",
  \"network_allowed\": $([ "$network" -eq 1 ] && echo true || echo false),
  \"result\": \"$result\",
  \"findings\": $issues, \"skipped\": $skipped, \"incomplete\": $incomplete,
  \"limitations\": \"Heuristic pattern matching. Clean means that no check reported anything, not that the project is secure.\",
  \"checks\": [
$records
  ]
}"
  if [ "$json" = "-" ]; then printf '%s\n' "$report" >&3
  else printf '%s\n' "$report" > "$json" || { echo "audit.sh: cannot write the JSON report" >&2; exit 3; }; fi
fi
exit "$code"
