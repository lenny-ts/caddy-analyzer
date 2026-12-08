# Mutation testing

Mutation testing makes small changes to the code (a `<` becomes `<=`, a condition is negated, a statement is removed) and runs the tests against each one. A change that makes a test fail is a killed mutant. A change no test notices is a surviving mutant: a place where the tests do not check what the code does. A survivor is a possible gap in the tests, not a bug report, and some survivors are equivalent mutants that cannot change behaviour at all.

The tool is [gomu](https://github.com/sivchari/gomu), run by `tools/mutation.sh`. [CONTRIBUTING.md](../CONTRIBUTING.md#mutation-testing) has the commands, and #128 tracks the work.

## How it runs

- **Pull requests** run gomu on changed non-test Go files, compared with the PR base commit (`bash tools/mutation.sh pr <base-sha>`). A 50-minute budget covers all files in CI, leaving time to publish the results. Files that could not start within the budget are listed as timeouts. The job is informational: `continue-on-error` keeps it from blocking a merge.
- **The full run** (`.github/workflows/mutation.yml`) runs weekly and on demand, with one job per file. The 210-minute file timeout is shorter than the 240-minute job timeout, leaving time to publish results. The aggregate summary compares the uploaded results against the expected targets and lists any missing targets.
- **Every file is a separate gomu run** with `--incremental=false`, so one slow or broken file cannot hide the results of another.
- **Reports are kept when the runner fails or times out.** The upload step uses `if: always()` to preserve the available reports and logs. A missing artifact (for example, if the runner was stopped before upload) is marked as missing by the aggregate summary.
- **A tooling failure is never read as a low score.** A file whose gomu run did not finish is listed as `timeout` or `tool-error`, with no score, under its own heading in the summary. Only finished files are scored, and the job fails only when a file did not finish.
- **Hanging test binaries have their own deadline.** The binary gets five seconds beyond gomu's per-mutant timeout so that it cannot hold the output pipe open after gomu cancels the `go test` command.
- **Each test binary is capped at 3 GB of address space** (`go test -exec prlimit`). The baseline found a mutant in `pkg/output/output.go` that makes a test allocate without bound: it reached 12 GB before the kernel killed it, and the run stopped with it. With the cap, that mutant fails its own test, which is what a test should do. 3 GB is the smallest round cap under which every package's tests pass (at 2 GB some test binaries run out of address space with about 50 MB in use), and 4 workers times 3 GB fits a 16 GB runner.

## Baseline

Measured on `develop` at f3a8b51 (v0.11.0 plus #172) with gomu v0.3.0 on Linux: all 72 non-test Go files under `cmd/` and `pkg/`, one file at a time, `--incremental=false`, 30-second test timeout. Nothing was left out of the measurement.

The first 21 files (`pkg/parser` through `pkg/output/html.go`) ran with 14 workers and no memory cap. The run then stopped on the out-of-memory mutant above, and the other 51 files ran with 8 workers and the 3 GB cap. The cap does not change a normal file's result: `pkg/config/suppression.go` gives the same 25 killed and 11 survived with and without it. The seconds column is wall time on a 16-core machine running other work, so it is only good for comparing files.

gomu scores a file as killed / (killed + survived + timed out + errors), so a mutant that makes a test hang counts against the score; many mutation tools count a timeout as detected instead. Mutants that do not compile ("not viable") are left out.

### By area, in #128's order

`pkg/guard/guard.go` holds parts of three areas (guard decisions, the expiry loop, and `loadState` / `saveState`), and it is counted under guard decisions here. Its survivors are split by function further down.

| Area | Files | Mutants | Killed | Survived | Timed out | Score |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Parsing | `pkg/parser/parser.go`, `pkg/reader/reader.go` | 1176 | 506 | 509 | 24 | 48.5% |
| Detection and authentication abuse | `pkg/analysis/` | 5111 | 2102 | 2598 | 20 | 44.5% |
| Guard decisions and allowlists | `pkg/guard/guard.go`, `pkg/guard/allowlist.go`, `pkg/guard/selfip.go` | 2197 | 948 | 899 | 103 | 48.3% |
| Ban expiry and escalation | `pkg/guard/offenders.go` | 432 | 227 | 166 | 4 | 57.2% |
| State recovery | `pkg/guard/state.go` | 125 | 51 | 64 | 1 | 44.0% |
| Blocklists | `pkg/blocklist/` | 471 | 209 | 190 | 6 | 51.6% |
| Configuration validation | `pkg/config/` | 224 | 108 | 89 | 0 | 54.8% |
| Report and export correctness | `pkg/output/`, `pkg/audit/`, `cmd/export_sigma.go`, `cmd/baseline.go`, `cmd/diff.go` | 4880 | 1404 | 3069 | 42 | 31.1% |
| Everything else | 43 files, listed below | 11359 | 4059 | 6282 | 60 | 39.0% |
| **Total** | 72 files | **25975** | **9614** | **13866** | **260** | **40.4%** |

The total includes 2,205 non-viable mutants that did not compile and 30 gomu errors. Non-viable mutants are excluded from the score; errors are included in its denominator.

### First follow-up: log ingestion

The parser was remeasured before and after the fixes using gomu v0.3.0 on Linux, six workers, and a five-second timeout per mutant. The report below is for `bash tools/mutation.sh run pkg/parser/parser.go`; the changed-files job uses the same per-file mode.

| `pkg/parser/parser.go` | Mutants | Killed | Survived | Timed out | Non-viable | Score |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Before | 590 | 241 | 279 | 0 | 70 | 46.3% |
| After | 590 | 283 | 234 | 0 | 73 | 54.7% |

The log reader was measured separately (`bash tools/mutation.sh run pkg/reader/reader.go`) with four workers, `GOMAXPROCS=2`, and a five-second timeout per mutant on both revisions.

| `pkg/reader/reader.go` | Mutants | Killed | Survived | Timed out | Non-viable | Errors | Score |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Before | 586 | 234 | 228 | 57 | 63 | 4 | 44.7% |
| After | 593 | 237 | 224 | 65 | 63 | 4 | 44.7% |

The reader's overall score stayed roughly flat. The new test killed mutations that dropped the subprocess error or discarded it before assigning it to the reader. These runs used a shorter timeout than the historical baseline below, so compare the two rows above rather than comparing them with that baseline.

Two production defects were confirmed with regression tests that failed before their respective fixes:

- The parser dropped response `Content-Type` when the header name was lowercase. The tests now cover case-insensitive lookup, preservation of the first value, and absent or empty values. They also cover missing assertions for TLS metadata and fractional timestamps exposed by the surviving parser mutants.
- The log reader discarded the exit status of the Docker, Kubernetes, and journald commands. It now reports a nonzero exit through `Err()` after delivering all output, including a final record without a newline.

The remaining survivors have not all been classified. Issue #128 tracks the rest of the analysis.

### By file

| File | Mutants | Killed | Survived | Timed out | Not viable | Errors | Score | Seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cmd/audit_notify.go` | 164 | 94 | 66 | 0 | 4 | 0 | 58.8% | 92 |
| `cmd/baseline.go` | 472 | 169 | 279 | 0 | 24 | 0 | 37.7% | 231 |
| `cmd/block.go` | 80 | 5 | 71 | 0 | 4 | 0 | 6.6% | 45 |
| `cmd/blocklist.go` | 327 | 71 | 222 | 1 | 33 | 0 | 24.1% | 152 |
| `cmd/caddy-analyze/main.go` | 2 | 0 | 0 | 0 | 2 | 0 | - | 14 |
| `cmd/config.go` | 197 | 87 | 93 | 0 | 17 | 0 | 48.3% | 87 |
| `cmd/diff.go` | 314 | 71 | 212 | 2 | 29 | 0 | 24.9% | 126 |
| `cmd/doctor.go` | 86 | 24 | 54 | 0 | 8 | 0 | 30.8% | 41 |
| `cmd/export_sigma.go` | 437 | 172 | 236 | 0 | 28 | 1 | 42.1% | 179 |
| `cmd/guard.go` | 709 | 216 | 470 | 2 | 19 | 2 | 31.3% | 301 |
| `cmd/ip.go` | 25 | 11 | 9 | 0 | 5 | 0 | 55.0% | 19 |
| `cmd/offender.go` | 48 | 15 | 26 | 0 | 7 | 0 | 36.6% | 28 |
| `cmd/pipeline.go` | 77 | 13 | 32 | 15 | 15 | 2 | 21.0% | 109 |
| `cmd/root.go` | 2164 | 1014 | 990 | 17 | 141 | 2 | 50.1% | 926 |
| `cmd/rules.go` | 174 | 83 | 72 | 0 | 19 | 0 | 53.5% | 77 |
| `cmd/suppress.go` | 144 | 58 | 69 | 0 | 17 | 0 | 45.7% | 65 |
| `cmd/tail.go` | 409 | 74 | 295 | 0 | 40 | 0 | 20.1% | 168 |
| `cmd/top.go` | 413 | 155 | 233 | 0 | 25 | 0 | 39.9% | 175 |
| `cmd/tuning.go` | 121 | 96 | 24 | 0 | 1 | 0 | 80.0% | 61 |
| `cmd/unban.go` | 177 | 7 | 161 | 0 | 9 | 0 | 4.2% | 83 |
| `cmd/update.go` | 20 | 0 | 19 | 0 | 1 | 0 | 0.0% | 20 |
| `cmd/whitelist.go` | 433 | 121 | 284 | 1 | 27 | 0 | 29.8% | 195 |
| `cmd/whitelist_lock_unix.go` | 1 | 0 | 0 | 0 | 1 | 0 | - | 14 |
| `cmd/whitelist_lock_windows.go` | 5 | 0 | 5 | 0 | 0 | 0 | 0.0% | 22 |
| `pkg/analysis/analysis.go` | 1038 | 384 | 570 | 1 | 83 | 0 | 40.2% | 223 |
| `pkg/analysis/auth_abuse.go` | 625 | 445 | 132 | 6 | 41 | 1 | 76.2% | 158 |
| `pkg/analysis/detect.go` | 2751 | 932 | 1596 | 13 | 210 | 0 | 36.7% | 852 |
| `pkg/analysis/explain.go` | 197 | 21 | 157 | 0 | 19 | 0 | 11.8% | 61 |
| `pkg/analysis/operational.go` | 93 | 69 | 13 | 0 | 11 | 0 | 84.1% | 32 |
| `pkg/analysis/suppression.go` | 407 | 251 | 130 | 0 | 26 | 0 | 65.9% | 117 |
| `pkg/audit/audit.go` | 192 | 73 | 103 | 6 | 8 | 2 | 39.7% | 90 |
| `pkg/audit/dispatcher.go` | 373 | 121 | 208 | 16 | 27 | 1 | 35.0% | 164 |
| `pkg/blocklist/blocklist.go` | 248 | 128 | 79 | 6 | 35 | 0 | 60.1% | 55 |
| `pkg/blocklist/cache.go` | 83 | 19 | 48 | 0 | 16 | 0 | 28.4% | 13 |
| `pkg/blocklist/fetcher.go` | 33 | 0 | 32 | 0 | 1 | 0 | 0.0% | 10 |
| `pkg/blocklist/parser.go` | 107 | 62 | 31 | 0 | 14 | 0 | 66.7% | 15 |
| `pkg/config/config.go` | 182 | 83 | 78 | 0 | 21 | 0 | 51.6% | 21 |
| `pkg/config/suppression.go` | 42 | 25 | 11 | 0 | 6 | 0 | 69.4% | 10 |
| `pkg/doctor/access_unix.go` | 4 | 1 | 2 | 0 | 1 | 0 | 33.3% | 8 |
| `pkg/doctor/access_windows.go` | 20 | 0 | 20 | 0 | 0 | 0 | 0.0% | 8 |
| `pkg/doctor/checks.go` | 851 | 292 | 470 | 2 | 87 | 0 | 38.2% | 88 |
| `pkg/doctor/doctor.go` | 120 | 74 | 34 | 0 | 12 | 0 | 68.5% | 18 |
| `pkg/enrich/enrich.go` | 84 | 25 | 38 | 2 | 19 | 0 | 38.5% | 45 |
| `pkg/enrich/geoip.go` | 691 | 164 | 428 | 4 | 95 | 0 | 27.5% | 104 |
| `pkg/guard/allowlist.go` | 80 | 45 | 23 | 2 | 10 | 0 | 64.3% | 82 |
| `pkg/guard/firewall/detect.go` | 85 | 1 | 61 | 0 | 23 | 0 | 1.6% | 23 |
| `pkg/guard/firewall/docker.go` | 146 | 39 | 86 | 0 | 21 | 0 | 31.2% | 32 |
| `pkg/guard/firewall/firewall.go` | 96 | 46 | 35 | 0 | 15 | 0 | 56.8% | 20 |
| `pkg/guard/firewall/hybrid.go` | 92 | 39 | 34 | 0 | 19 | 0 | 53.4% | 21 |
| `pkg/guard/firewall/iptables.go` | 204 | 90 | 88 | 0 | 26 | 0 | 50.6% | 34 |
| `pkg/guard/firewall/nftables.go` | 216 | 95 | 102 | 0 | 19 | 0 | 48.2% | 38 |
| `pkg/guard/guard.go` | 1860 | 802 | 752 | 95 | 200 | 11 | 48.3% | 1563 |
| `pkg/guard/offenders.go` | 432 | 227 | 166 | 4 | 35 | 0 | 57.2% | 376 |
| `pkg/guard/selfip.go` | 257 | 101 | 124 | 6 | 26 | 0 | 43.7% | 174 |
| `pkg/guard/state.go` | 125 | 51 | 64 | 1 | 9 | 0 | 44.0% | 124 |
| `pkg/output/defang.go` | 26 | 16 | 1 | 0 | 9 | 0 | 94.1% | 14 |
| `pkg/output/html.go` | 453 | 73 | 334 | 0 | 46 | 0 | 17.9% | 65 |
| `pkg/output/output.go` | 2218 | 577 | 1485 | 3 | 153 | 0 | 27.9% | 164 |
| `pkg/output/remote.go` | 363 | 132 | 187 | 15 | 27 | 2 | 39.3% | 141 |
| `pkg/output/suppression.go` | 32 | 0 | 24 | 0 | 8 | 0 | 0.0% | 25 |
| `pkg/parser/parser.go` | 590 | 241 | 279 | 0 | 70 | 0 | 46.3% | 26 |
| `pkg/progress/progress.go` | 166 | 88 | 58 | 10 | 8 | 2 | 55.7% | 77 |
| `pkg/reader/reader.go` | 586 | 265 | 230 | 24 | 63 | 4 | 50.7% | 120 |
| `pkg/selfupdate/cosign.go` | 230 | 75 | 141 | 1 | 13 | 0 | 34.6% | 56 |
| `pkg/selfupdate/extract.go` | 164 | 43 | 109 | 0 | 12 | 0 | 28.3% | 28 |
| `pkg/selfupdate/github.go` | 183 | 83 | 86 | 0 | 14 | 0 | 49.1% | 29 |
| `pkg/selfupdate/replace.go` | 79 | 15 | 49 | 0 | 15 | 0 | 23.4% | 16 |
| `pkg/selfupdate/selfupdate.go` | 351 | 144 | 182 | 0 | 25 | 0 | 44.2% | 52 |
| `pkg/selfupdate/verify.go` | 137 | 75 | 41 | 1 | 20 | 0 | 64.1% | 46 |
| `pkg/selfupdate/version.go` | 190 | 129 | 49 | 2 | 10 | 0 | 71.7% | 55 |
| `pkg/tui/dashboard.go` | 1067 | 284 | 699 | 0 | 84 | 0 | 28.9% | 140 |
| `pkg/types/types.go` | 407 | 113 | 275 | 2 | 17 | 0 | 29.0% | 59 |

### `pkg/guard/guard.go` survivors by function (top 15)

`loadState` and `saveState` (state recovery) hold 80 survivors between them, and `runExpiryLoop` (ban expiry) 48.

| Function | Survived | Mutants |
| --- | ---: | ---: |
| `Run` | 107 | 179 |
| `New` | 58 | 108 |
| `loadState` | 58 | 106 |
| `detectAnomaly` | 52 | 70 |
| `runExpiryLoop` | 48 | 108 |
| `Evaluate` | 42 | 111 |
| `evaluate` | 35 | 139 |
| `ensureChainAndJump` | 32 | 37 |
| `block` | 25 | 114 |
| `subnetKey` | 24 | 56 |
| `checkImmediateBlock` | 24 | 64 |
| `saveState` | 22 | 42 |
| `resetWindow` | 21 | 39 |
| `runCmd` | 18 | 20 |
| `subnetSum` | 17 | 35 |

## What the baseline does not tell you

- **Platform files cannot be killed on Linux.** `cmd/whitelist_lock_windows.go` and `pkg/doctor/access_windows.go` only build on Windows. The historical Linux baseline counted all their mutants as surviving; the runner now explicitly skips these files on Linux. A Windows run could measure them later.
- **Timeouts count against the score.** `pkg/guard/guard.go` has 95 timed-out mutants. Most are removed statements and changed conditions that leave a test waiting until its deadline: removing `defer sc.mu.Unlock()` in `slidingCounters.add` deadlocks the next caller, and the four changes to the slice bound in the expiry heap's `Pop` time out as well. A test that hangs did notice the change, so that file's real score is somewhat higher than the table shows.
- **A survivor is not a bug.** Each one has to be read: it is an equivalent mutant (the change cannot alter behaviour), a gap a meaningful assertion closes, or a real defect. That sorting is the work of the follow-up pull requests below.

## Out of scope for test strengthening, and why

Nothing is excluded from the measurement. These files are measured but left out of the follow-up test work unless you want them in:

| Files | Why |
| --- | --- |
| `cmd/whitelist_lock_windows.go`, `pkg/doctor/access_windows.go` | Windows-only; their mutants cannot run on Linux CI (above). |
| `pkg/tui/dashboard.go` | The live dashboard. 534 of its 699 survivors are boundary, string-literal, comparison and arithmetic changes in the render and table functions (`renderOperational`, `initTables`, `refreshTables`, ...), where an assertion would pin layout rather than behaviour. |
| `pkg/progress/progress.go` | The progress bar `cmd` writes to stderr. No output format or decision reads it. |
| `pkg/selfupdate/*` | The update path is mostly network and file replacement. Its verification steps (`verify.go`, `cosign.go`) are security relevant, so they are the exception: they belong with the report and export work if you agree. |
| `pkg/guard/firewall/*` command construction | `iptables`, `nft` and `docker` command lines, which tests reach through a fake runner. These are not excluded yet: the guard pull request sorts their survivors first, and any that stay out are listed there with the reason. |

## Follow-up plan

One pull request per area, in #128's order, each with before and after numbers for that area from the same run as above:

1. Parsing (`pkg/parser`, `pkg/reader`)
2. Detection and authentication abuse (`pkg/analysis`)
3. Guard decisions and allowlists (`pkg/guard/guard.go`, `allowlist.go`, `selfip.go`, and the firewall survivors)
4. Ban expiry and escalation (`pkg/guard/offenders.go` and the expiry loop in `guard.go`)
5. State recovery (`pkg/guard/state.go` and `loadState` / `saveState` in `guard.go`)
6. Blocklists (`pkg/blocklist`)
7. Configuration validation (`pkg/config`)
8. Report and export correctness (`pkg/output`, `pkg/audit`, `cmd/export_sigma.go`, `cmd/baseline.go`, `cmd/diff.go`)

Each pull request sorts the area's survivors into actionable and equivalent, adds the assertions and edge cases that kill the actionable ones, and puts every confirmed defect in a commit of its own: a regression test that fails on the original code, then the smallest root-cause fix. Correct behaviour is never changed only to kill a mutant. #128 stays open until the last one is in.
