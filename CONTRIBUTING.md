# Contributing to caddy-analyzer

Thank you for your interest in contributing to `caddy-analyzer`! We welcome contributions from everyone.

## Development Setup

1. Prerequisites: [Go](https://go.dev) (v1.25+).
2. Clone the repository:
   ```bash
   git clone https://github.com/lenny-ts/caddy-analyzer.git
   cd caddy-analyzer
   ```
3. Run tests:
   ```bash
   go test -race ./...
   ```
4. Build binary:
   ```bash
   go build -o caddy-analyze ./cmd/caddy-analyze
   ```

## Code Quality

Before submitting a PR, ensure all checks pass:

```bash
# Format
gofmt -w .

# Vet
go vet ./...

# Lint (golangci-lint must be installed)
golangci-lint run

# Tests with race detector
go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out | tail -1

# Vulnerability scan
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

CI enforces a **60%** total coverage threshold.

### Mutation testing

Mutation testing changes the code in small ways (a `<` becomes `<=`, a condition is negated, a statement is removed) and checks that a test fails each time. A change no test notices is a surviving mutant, which points at a possible gap in the tests. It is not a bug report by itself. The tool is [gomu](https://github.com/sivchari/gomu), and `tools/mutation.sh` runs it.

```bash
make mutation-pr                         # files changed since origin/develop
make mutation-pr BASE=<sha>              # files changed since a given commit
make mutation MUTATION_TARGET=pkg/parser # one package or one file, every mutant
make mutation                            # every package, one file at a time (hours)
```

Reports go to `mutation-reports/`: a JSON report and a log per file, and `summary.tsv`. In CI, pull requests run the changed files only, and `.github/workflows/mutation.yml` runs everything weekly and on demand, split into one job per package (and per file for `cmd`, `pkg/analysis`, `pkg/guard` and `pkg/output`). Reports are uploaded even when a job fails or times out. Neither run fails a build on a score; a file that did not finish is listed as a tooling failure or timeout in the summary, never as a low score. [docs/mutation-testing.md](docs/mutation-testing.md) has the baseline and what is out of scope.

## Pull Request Guidelines

- Ensure all existing tests pass (`go test -race ./...`).
- Add unit test cases for any new features or security signatures.
- Keep commits clean and descriptive.
- New detection patterns must include a confidence score (1-10) and pass `TestPatternUniqueness` (no duplicates).
- New blocklist sources must be added to `DefaultSources` in `pkg/blocklist/blocklist.go` with a test entry in `pkg/blocklist/blocklist_test.go`.
- New GeoIP or enrichment sources must implement the `Enricher` interface in `pkg/enrich/enrich.go`.
- Guard rule changes must include a test in `pkg/guard/guard_test.go` or `pkg/guard/blocklist_test.go`.

## Blocklist Source Format

Blocklist config files support two JSON shapes:

**Source array** (simple):
```json
[{"name": "my-feed", "url": "https://example.com/list.txt"}]
```

**Full object** (with defaults control):
```json
{
  "no_defaults": false,
  "custom_sources": [{"name": "my-feed", "url": "https://example.com/list.txt"}],
  "remove_sources": ["tor-exit-nodes"]
}
```

Use `caddy-analyze blocklist init` to write current CLI settings to the config file.
