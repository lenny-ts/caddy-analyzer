#!/usr/bin/env bash
# Exercise runner failures without compiling or executing real mutants.
set -euo pipefail

runner="$(cd "$(dirname "$0")" && pwd)/mutation.sh"
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
git init --quiet
mkdir -p bin pkg/example
for file in a b; do printf 'package example\n' > "pkg/example/$file.go"; done
git add pkg
git -c user.name='Mutation runner test' -c user.email='test@example.com' \
  -c commit.gpgsign=false commit --quiet -m 'Create test sources'

cat > bin/go <<'EOF'
#!/usr/bin/env bash
case "$FAKE_GOMU" in
  valid)
    printf '%s\n' '{"totalMutants":1,"statistics":{"killed":1,"survived":0,"timedOut":0,"notViable":0,"errors":0,"mutationScore":100}}' > mutation-report.json
    ;;
  malformed) printf '{' > mutation-report.json ;;
  no-report) exit 0 ;;
  slow) sleep 30 ;;
  *) exit 2 ;;
esac
EOF
chmod +x bin/go
export PATH="$fixture/bin:$PATH"
export MUTATION_OUT="$fixture/reports"
summary="$MUTATION_OUT/summary.tsv"

expect_failure() {
  if bash "$runner" "$@"; then
    echo "Expected mutation runner to fail: $*" >&2
    exit 1
  fi
}

file=pkg/example/a.go
FAKE_GOMU=valid bash "$runner" run "$file"
grep -qF "$file"$'\tok\t' "$summary"

for mode in no-report malformed; do
  FAKE_GOMU=$mode expect_failure run "$file"
  [ "$(wc -l < "$summary")" -eq 2 ]
  grep -qF "$file"$'\ttool-error\t' "$summary"
done

for file in pkg/example/{a,b}.go; do printf '// changed\n' >> "$file"; done
FAKE_GOMU=slow MUTATION_PR_TIMEOUT=1 expect_failure pr HEAD
[ "$(grep -cF $'\ttimeout\t' "$summary")" -eq 2 ]
grep -qF $'pkg/example/b.go\ttimeout\t124\t0\t' "$summary"

markdown=$(bash "$runner" summary "$MUTATION_OUT" '["pkg/example/a.go","pkg/example/b.go","pkg/example/c.go"]')
grep -qF "| \`pkg/example/c.go\` | missing |" <<< "$markdown"
