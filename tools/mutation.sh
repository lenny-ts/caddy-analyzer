#!/usr/bin/env bash
# Mutation testing with gomu (https://github.com/sivchari/gomu).
#
#   tools/mutation.sh targets           JSON list of full-run targets, for the CI matrix
#   tools/mutation.sh run [target...]   full run, one file at a time (default: every package)
#   tools/mutation.sh pr <base-sha>     only the Go files changed since <base-sha>
#   tools/mutation.sh summary [dir]     Markdown summary of every summary.tsv under dir
#
# A target is a package directory (each non-test .go file in it) or a single .go file.
# Each file's JSON report and log go to $MUTATION_OUT (default mutation-reports/), with one
# row in summary.tsv. A row's status is "ok" when gomu finished and wrote a report,
# "timeout" when the file ran past MUTATION_FILE_TIMEOUT, and "tool-error" for anything
# else, so a tooling failure is never read as a low score. The score never sets the exit
# code: run and pr exit 1 only when a file did not finish.
set -uo pipefail

GOMU_VERSION="${GOMU_VERSION:-v0.3.0}"
OUT="${MUTATION_OUT:-mutation-reports}"
WORKERS="${MUTATION_WORKERS:-4}"
TEST_TIMEOUT="${MUTATION_TEST_TIMEOUT:-30}"   # seconds for one test run of one mutant
FILE_TIMEOUT="${MUTATION_FILE_TIMEOUT:-3600}" # seconds for every mutant of one file
MEM_LIMIT="${MUTATION_MEM_LIMIT:-3221225472}" # address space per test binary, in bytes
# Packages run file by file in CI: one job each would take too long.
SPLIT_BY_FILE="${MUTATION_SPLIT_BY_FILE:-cmd pkg/analysis pkg/guard pkg/output}"

GOMU=(go run "github.com/sivchari/gomu/cmd/gomu@${GOMU_VERSION}")
COLUMNS_TSV=$'file\tstatus\texit\tseconds\tmutants\tkilled\tsurvived\ttimed_out\tnot_viable\terrors\tscore'

# A mutant can make a test allocate without bound: one in pkg/output/output.go took a test
# binary to 12 GB and the machine down with it. So each test binary gets an address-space
# cap (3 GB is the smallest that every package's tests pass under), and a runaway mutant
# fails its own test instead. gomu itself is not capped: it type-checks the module. Keep
# workers x cap below the machine's memory; the defaults (4 x 3 GB) fit a 16 GB runner.
TEST_ARGS=()
if command -v prlimit >/dev/null 2>&1; then
  TEST_ARGS=(-- -exec "prlimit --as=${MEM_LIMIT} --")
else
  echo "mutation: prlimit not found, test binaries run without a memory cap" >&2
fi

init() {
  mkdir -p "$OUT"
  [ -f "$OUT/summary.tsv" ] || printf '%s\n' "$COLUMNS_TSV" > "$OUT/summary.tsv"
}

# record <label> <status> <exit> <seconds> <json>
record() {
  local counts=$'\t\t\t\t\t\t'
  if [ -f "$5" ]; then
    counts="$(jq -r '[.totalMutants, .statistics.killed, .statistics.survived,
      .statistics.timedOut, .statistics.notViable, .statistics.errors,
      ((.statistics.mutationScore // 0) * 10 | round / 10)] | @tsv' "$5")"
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$counts" >> "$OUT/summary.tsv"
}

# gomu_once <label> <name> <gomu run args...>
gomu_once() {
  local label="$1" name="$2" rc start status
  shift 2
  rm -f mutation-report.json
  start=$(date +%s)
  timeout "$FILE_TIMEOUT" "${GOMU[@]}" run "$@" --threshold 0 --fail-on-gate=false \
    --workers "$WORKERS" --timeout "$TEST_TIMEOUT" --output json "${TEST_ARGS[@]}" \
    > "$OUT/$name.log" 2>&1
  rc=$?
  [ -f mutation-report.json ] && mv mutation-report.json "$OUT/$name.json"
  if [ "$rc" -eq 124 ]; then
    status=timeout
  elif [ "$rc" -eq 0 ] && [ -f "$OUT/$name.json" ]; then
    status=ok
  else
    status=tool-error
  fi
  record "$label" "$status" "$rc" "$(($(date +%s) - start))" "$OUT/$name.json"
  echo "mutation: $label: $status" >&2
  [ "$status" = ok ]
}

files_of() {
  if [ -d "$1" ]; then
    find "$1" -maxdepth 1 -name '*.go' ! -name '*_test.go' | sort
  else
    printf '%s\n' "$1"
  fi
}

packages() {
  find cmd pkg -name '*.go' ! -name '*_test.go' -exec dirname {} \; | sort -u
}

cmd_targets() {
  local dir split
  for dir in $(packages); do
    split=0
    for s in $SPLIT_BY_FILE; do [ "$dir" = "$s" ] && split=1; done
    if [ "$split" = 1 ]; then files_of "$dir"; else printf '%s\n' "$dir"; fi
  done | jq -R . | jq -sc .
}

cmd_run() {
  local failed=0 target f
  init
  # shellcheck disable=SC2046 # package paths have no spaces
  [ "$#" -gt 0 ] || set -- $(packages)
  for target in "$@"; do
    for f in $(files_of "$target"); do
      gomu_once "$f" "$(printf '%s' "$f" | tr '/' '_')" "./$f" --incremental=false || failed=1
    done
  done
  return "$failed"
}

cmd_pr() {
  local base="${1:?usage: tools/mutation.sh pr <base-sha>}"
  init
  if git diff --quiet "$base" -- '*.go' ':!*_test.go'; then
    echo "mutation: no non-test Go file changed since $base" >&2
    record "no Go file changed since ${base:0:7}" ok 0 0 ""
    return 0
  fi
  gomu_once "changed since ${base:0:7}" pr . --base-sha "$base"
}

cmd_summary() {
  local dir="${1:-$OUT}"
  find "$dir" -name summary.tsv -exec tail -n +2 {} \; 2>/dev/null | sort | awk -F'\t' '
    function score(k, s, t, e) { d = k + s + t + e; return d ? sprintf("%.1f%%", 100 * k / d) : "-" }
    {
      rows++
      if ($2 != "ok") { bad[++nbad] = sprintf("| `%s` | %s | exit %s after %ss |", $1, $2, $3, $4); next }
      if ($5 == "" || $5 == 0) { empty[++nempty] = $1; next }
      pkg = $1; if (pkg ~ /\.go$/) sub(/\/[^\/]*$/, "", pkg)
      if (!(pkg in seen)) { seen[pkg] = 1; order[++npkg] = pkg }
      files[pkg]++; m[pkg] += $5; k[pkg] += $6; s[pkg] += $7; t[pkg] += $8; e[pkg] += $10
      M += $5; K += $6; S += $7; T += $8; N += $9; E += $10
    }
    END {
      if (!rows) { print "No mutation results found."; exit }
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
      if (nbad) {
        print "\nThese did not finish, so they have no score. They are tooling failures or timeouts, not low scores:\n"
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
