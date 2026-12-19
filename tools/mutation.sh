#!/usr/bin/env bash
# Mutation testing with gomu (https://github.com/sivchari/gomu).
#
#   tools/mutation.sh targets           JSON list of full-run targets, for the CI matrix
#   tools/mutation.sh run [target...]   full run, one file at a time (default: every package)
#   tools/mutation.sh pr <base-sha>     only the Go files changed since <base-sha>
#   tools/mutation.sh summary [dir]     Markdown summary of the report artifacts
#
# A target is a package directory (each non-test .go file in it) or a single .go file.
# Each file's JSON report and log go to $MUTATION_OUT (default mutation-reports/), with one
# row in summary.tsv. A row's status is "ok" when gomu finished and wrote a report,
# "timeout" when the file ran past MUTATION_FILE_TIMEOUT, and "tool-error" for anything
# else, so a tooling failure is never read as a low score. The score never sets the exit
# code: run and pr exit 1 only when a file did not finish.
set -euo pipefail

GOMU_VERSION="${GOMU_VERSION:-v0.3.0}"
OUT="${MUTATION_OUT:-mutation-reports}"
WORKERS="${MUTATION_WORKERS:-4}"
TEST_TIMEOUT="${MUTATION_TEST_TIMEOUT:-30}"   # seconds for one test run of one mutant
FILE_TIMEOUT="${MUTATION_FILE_TIMEOUT:-3600}" # seconds for every mutant of one file
PR_TIMEOUT="${MUTATION_PR_TIMEOUT:-3300}"     # seconds for the whole incremental run
MEM_LIMIT="${MUTATION_MEM_LIMIT:-3221225472}" # address space per test binary, in bytes

GOMU=(go run "github.com/sivchari/gomu/cmd/gomu@${GOMU_VERSION}")
COLUMNS_TSV=$'file\tstatus\texit\tseconds\tmutants\tkilled\tsurvived\ttimed_out\tnot_viable\terrors\tscore'

# A mutant can make a test allocate without bound: one in pkg/output/output.go took a test
# binary to 12 GB and the machine down with it. So each test binary gets an address-space
# cap (3 GB is the smallest that every package's tests pass under), and a runaway mutant
# fails its own test instead. gomu itself is not capped: it type-checks the module. Keep
# workers x cap below the machine's memory; the defaults (4 x 3 GB) fit a 16 GB runner.
TEST_ARGS=()
if command -v prlimit >/dev/null 2>&1; then
  TEST_ARGS=(-exec "prlimit --as=${MEM_LIMIT} --")
fi

init() {
  # gomu writes mutation-report.json and its history in the working directory.
  exec 9>"$(git rev-parse --git-path mutation.lock)"
  if ! flock -n 9; then
    echo "mutation: another run is using this checkout" >&2
    exit 1
  fi
  if ! [[ "$FILE_TIMEOUT" =~ ^[1-9][0-9]*$ && "$PR_TIMEOUT" =~ ^[1-9][0-9]*$ &&
          "$TEST_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
    echo "mutation: time limits must be positive integers (seconds)" >&2
    exit 2
  fi
  if [ "${#TEST_ARGS[@]}" -eq 0 ]; then
    echo "mutation: prlimit not found, test binaries run without a memory cap" >&2
  fi
  mkdir -p "$OUT"
  REPORTS=$(mktemp -d "$OUT/results.XXXXXX")
  echo "mutation: logs and reports: $REPORTS" >&2
  printf '%s\n' "$COLUMNS_TSV" > "$OUT/summary.tsv"
}

# record <label> <status> <exit> <seconds> [counts]
record() {
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "${5:-$'\t\t\t\t\t\t'}" >> "$OUT/summary.tsv" || exit 1
}

# gomu_once <file> <time limit>
gomu_once() {
  local file="$1" limit="$2" rc=0 start="$SECONDS" status counts=""
  local report="$REPORTS/$file.json" log="$REPORTS/$file.log"
  if [[ "$file" == *_windows.go ]] && [ "$(uname -s)" = Linux ]; then
    record "$file" skipped 0 0
    return 0
  fi
  if [[ "$file" == /* || "/$file/" == */../* ]]; then
    record "invalid target: $file" tool-error 1 0
    return 1
  fi
  mkdir -p "$(dirname "$report")" || exit 1
  rm -f -- mutation-report.json || exit 1
  # gomu cancels the go command at TEST_TIMEOUT, but a spawned test binary
  # can still keep its output pipe open. Bound the binary just after gomu's limit.
  timeout --kill-after=5 "$limit" "${GOMU[@]}" run "./$file" --incremental=false --threshold 0 --fail-on-gate=false \
    --workers "$WORKERS" --timeout "$TEST_TIMEOUT" --output json -- \
    -timeout "$((TEST_TIMEOUT + 5))s" "${TEST_ARGS[@]}" \
    > "$log" 2>&1 || rc=$?
  if [ -f mutation-report.json ]; then
    mv -- mutation-report.json "$report" || exit 1
  fi
  if [ "$rc" -eq 124 ]; then
    status=timeout
  else
    status=tool-error
    if [ "$rc" -eq 0 ]; then
      if counts="$(jq -ers '
        if length == 1 then .[0] else error("expected one report") end
        | [.totalMutants, .statistics.killed, .statistics.survived,
           .statistics.timedOut, .statistics.notViable, .statistics.errors,
           .statistics.mutationScore]
        | if all(.[]; type == "number") and (.[0] == (.[1:6] | add))
          then @tsv else error("missing or inconsistent statistics") end
        ' "$report" 2>> "$log")"; then
        status=ok
      else
        printf 'mutation: gomu produced no valid JSON report\n' >> "$log"
        rc=1
      fi
    fi
  fi
  record "$file" "$status" "$rc" "$((SECONDS - start))" "$counts"
  echo "mutation: $file: $status" >&2
  [ "$status" = ok ]
}

files_of() {
  if [ "$#" -eq 0 ]; then
    find cmd pkg -type f -name '*.go' ! -name '*_test.go' | sort
  elif [ -d "$1" ]; then
    find "${1#./}" -maxdepth 1 -type f -name '*.go' ! -name '*_test.go' | sort
  else
    printf '%s\n' "${1#./}"
  fi
}

cmd_targets() {
  files_of | jq -Rn '[inputs]'
}

cmd_run() {
  local failed=0 target files f
  init
  if [ "$#" -eq 0 ]; then
    files=$(files_of)
  else
    files=$(
      for target in "$@"; do files_of "$target" || exit 1; done | sort -u
    )
  fi
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    gomu_once "$f" "$FILE_TIMEOUT" || failed=1
  done <<< "$files"
  return "$failed"
}

cmd_pr() {
  local base="${1:?usage: tools/mutation.sh pr <base-sha>}"
  local f remaining limit failed=0
  init
  changed_files=$(mktemp)
  trap 'rm -f -- "$changed_files"' EXIT
  if ! git diff --name-only -z --no-renames --diff-filter=AMT --no-relative "$base" -- '*.go' ':!*_test.go' > "$changed_files"; then
    record "diff against $base" tool-error 1 0
    return 1
  fi
  if [ ! -s "$changed_files" ]; then
    record "no non-test Go files changed since ${base:0:7}" ok 0 0
    return 0
  fi
  local deadline=$((SECONDS + PR_TIMEOUT))
  while IFS= read -r -d '' f; do
    remaining=$((deadline - SECONDS))
    if [ "$remaining" -le 0 ]; then
      record "$f" timeout 124 0
      failed=1
      continue
    fi
    limit=$FILE_TIMEOUT
    if [ "$remaining" -lt "$limit" ]; then limit=$remaining; fi
    gomu_once "$f" "$limit" || failed=1
  done < "$changed_files"
  return "$failed"
}

summary_rows() {
  local dir="$1" target expected
  if [ -d "$dir" ]; then
    find "$dir" -name summary.tsv -type f -exec tail -n +2 {} \; || return 1
  fi
  expected=$(jq -r '.[]' <<< "$2") || return 1
  [ -n "$expected" ] || return 0
  while IFS= read -r target; do
    printf '%s\tmissing\n' "$target"
  done <<< "$expected"
}

cmd_summary() {
  local dir="${1:-$OUT}" expected="${2:-[]}"
  summary_rows "$dir" "$expected" | sort | awk -F'\t' '
    function score(k, s, t, e) { d = k + s + t + e; return d ? sprintf("%.1f%%", 100 * k / d) : "-" }
    $2 == "missing" { expected[$1] = 1; next }
    {
      if ($1 in reported) { duplicates[$1] = 1; next }
      reported[$1] = 1
      rows++
      if ($2 == "skipped") { skipped[++nskipped] = $1; next }
      if ($2 != "ok") { bad[++nbad] = sprintf("| `%s` | %s | exit %s after %ss |", $1, $2, $3, $4); next }
      if ($5 == "" || $5 == 0) { empty[++nempty] = $1; next }
      pkg = $1; if (pkg ~ /\.go$/) sub(/\/[^\/]*$/, "", pkg)
      if (!(pkg in seen)) { seen[pkg] = 1; order[++npkg] = pkg }
      files[pkg]++; m[pkg] += $5; k[pkg] += $6; s[pkg] += $7; t[pkg] += $8; e[pkg] += $10
      M += $5; K += $6; S += $7; T += $8; N += $9; E += $10
    }
    END {
      for (target in expected) {
        if (!(target in reported)) bad[++nbad] = sprintf("| `%s` | missing | no result uploaded |", target)
      }
      for (target in duplicates) bad[++nbad] = sprintf("| `%s` | duplicate | more than one result uploaded |", target)
      if (!rows && !nbad) { print "No mutation results found."; exit }
      print "### Mutation testing\n"
      if (npkg) {
        printf "%d mutants: %d killed, %d survived, %d timed out, %d not viable, %d errors. Score %s.\n\n", M, K, S, T, N, E, score(K, S, T, E)
        print "| Package | Files | Mutants | Killed | Survived | Score |"
        print "| --- | ---: | ---: | ---: | ---: | ---: |"
        for (i = 1; i <= npkg; i++) { p = order[i]
          printf "| `%s` | %d | %d | %d | %d | %s |\n", p, files[p], m[p], k[p], s[p], score(k[p], s[p], t[p], e[p]) }
        print "\nThe score is killed / (killed + survived + timed out + errors). Not-viable mutants do not compile and are left out."
      } else {
        print "No mutants were run."
      }
      for (i = 1; i <= nempty; i++) printf "\nNothing to mutate: `%s`.\n", empty[i]
      for (i = 1; i <= nskipped; i++) printf "\nSkipped Windows-only target on Linux: `%s`.\n", skipped[i]
      if (nbad) {
        print "\nThe run is incomplete. Scores only cover reported, completed targets:\n"
        print "| Target | Status | Detail |"; print "| --- | --- | --- |"
        for (i = 1; i <= nbad; i++) print bad[i]
      }
    }'
}

case "${1:-}" in
  targets) cmd_targets ;;
  run) shift; cmd_run "$@" ;;
  pr) shift; cmd_pr "$@" ;;
  summary) shift; cmd_summary "$@" ;;
  *) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
