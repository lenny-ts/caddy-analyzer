<p align="center">
  <img src="caddy-analyzer-logo.png" width="280" alt="caddy-analyzer logo">
</p>

<p align="center">
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.27.5-38bdf8?style=flat-square&logo=go" alt="Go Version"></a>
  <a href="https://pkg.go.dev/github.com/lenny-ts/caddy-analyzer"><img src="https://pkg.go.dev/badge/github.com/lenny-ts/caddy-analyzer.svg" alt="Go Reference"></a>
  <a href="https://lenny-ts.github.io/caddy-analyzer/"><img src="https://img.shields.io/badge/Documentation-238636?style=flat-square&logo=github" alt="Documentation"></a>
  <a href="https://github.com/lenny-ts/caddy-analyzer/actions"><img src="https://github.com/lenny-ts/caddy-analyzer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://coveralls.io/github/lenny-ts/caddy-analyzer"><img src="https://coveralls.io/repos/github/lenny-ts/caddy-analyzer/badge.svg?branch=main" alt="Code coverage"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-purple.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/lenny-ts/caddy-analyzer/releases"><img src="https://img.shields.io/github/v/release/lenny-ts/caddy-analyzer?style=flat-square&color=fbbf24" alt="Release"></a>
  <a href="https://github.com/lenny-ts/caddy-analyzer"><img src="https://img.shields.io/github/stars/lenny-ts/caddy-analyzer?style=flat-square" alt="Stars"></a>
</p>

<p align="center"><strong>🛡️ 26 attack categories · Dual-pass evasion-resistant engine · Real-time iptables firewall guard · Sigma export · MITRE ATT&CK tagged</strong></p>

---

## Demo

![](assets/demo.gif)

---

## Security Detection Engine

Enable `--detect` to scan Caddy v2 access logs for **26 attack categories**. The dual-pass engine checks the URL-decoded and raw URI. Reports group suspicious requests by source IP; use `--explain` to inspect available MITRE ATT&CK IDs, or `export-sigma` to export built-in signature categories for SIEM import.

| Category | Covers | Example Patterns |
|---|---|---|
| **SQL Injection** | SQLi probes, blind injection, DB fingerprinting | `UNION SELECT`, `OR 1=1`, `pg_sleep`, `INTO OUTFILE`, `@@version`, etc. |
| **NoSQL Injection** | MongoDB operators, JS eval injection | `$ne`, `$gt`, `$regex`, `$where`, `$nin`, `%24ne`, etc. |
| **XSS** | Reflected/stored/DOM XSS, event handlers, protocol JS | `<script`, `onerror=`, `onfocus=`, `alert(`, `document.cookie`, `data:text/html`, etc. |
| **SSTI** | Server-side template injection (Jinja2, Freemarker, ERB, Thymeleaf, Twig, etc.) | `__class__`, `__mro__`, `freemarker`, `nunjucks`, `{{7*7}}`, `os.popen`, `<#assign`, `<%=`, `__${...}__`, etc. |
| **SSRF** | Cloud metadata, loopback/private IPs, protocol smuggling | `169.254.169.254`, `0x7f000001`, `gopher://`, `dict://`, `redis://`, etc. |
| **RCE** | Shell injection, reverse shells, downloaders, LOLBins, deserialization | `/bin/sh`, `whoami`, `/dev/tcp/`, `powershell`, `certutil`, `eval()`, `rO0AB`, `_$$ND_FUNC$$_`, etc. |
| **Path Traversal / LFI** | Directory traversal, null byte, `/proc/` filesystem, Windows system files | `../`, `..%00`, `/etc/passwd`, `/proc/self/*`, `php://input`, etc. |
| **GraphQL Introspection** | Schema discovery queries | `__schema`, `__type`, `IntrospectionQuery`, etc. |
| **Log4j / JNDI** | Log4Shell, JNDI lookups, env/sys access, obfuscated variants | `${jndi:ldap://`, `${env:`, `${lower:jndi`, `${::-j}`, etc. |
| **XXE / XInclude** | XML entity expansion, external DTD, XInclude | `<!ENTITY`, `SYSTEM`, `PUBLIC`, `xi:include`, `xpointer`, etc. |
| **Open Redirect** | URL parameter injection, protocol-relative URLs, backslash bypass | `?url=http://`, `?redirect=//`, `//evil.com`, `?url=/\`, etc. |
| **LDAP Injection** | LDAP filter manipulation | `(&(`, `(|(`, `)(|(`, URL-encoded operators, etc. |
| **XPath Injection** | XPath query manipulation | `]\|//*`, `.//*`, etc. |
| **CRLF / Log Injection** | HTTP response header injection, log poisoning, Java ghost bits | `%0d%0aSet-Cookie:`, `%0d%0aLocation:`, literal CRLF, `%E5%98%8A%E5%98%8D`, etc. |
| **Prototype Pollution** | JS prototype chain tampering | `__proto__`, `constructor.prototype`, JSON payloads, etc. |
| **SSI Injection** | Server-side include directive injection | `<!--#exec cmd=`, `#include virtual=`, `#echo var=`, etc. |
| **User-Agent Rotation** | Behavioral heuristic — IPs rotating ≥10 distinct UAs | credential stuffing, evasive scanners, etc. |
| **JWT Abuse** | JWT alg:none bypass, token in URI, kid path traversal, Bearer token leak | `eyJ...` in URI, `"alg":"none"`, `kid":"../../../`, `Authorization: Bearer`, etc. |
| **Object Enumeration** | BOLA/IDOR — sequential ID enumeration per path template | `/api/users/1`, `/api/users/2`, `/api/users/3` (≥10 distinct IDs), etc. |
| **Beaconing / C2** | Periodic callback detection (C2 beaconing) | inter-arrival CV < 0.25, 10-50 samples per path, etc. |
| **LFI Wrapper Abuse** | PHP stream wrappers for file read/execution | `phar://`, `data://`, `expect://`, `compress.zlib`, etc. |
| **Sensitive File Probes** | Credentials, backups, configs, source code, git exposure | `.env`, `.git/config`, `id_rsa`, `dump.sql`, `phpinfo.php`, etc. |
| **Admin Probes** | DB admin panels, Spring Actuator, heapdumps, API docs, VCS metadata | `/phpmyadmin`, `/actuator/*`, `/h2-console`, `/swagger-ui`, etc. |
| **WordPress Probes** | Plugin scanning, XML-RPC, rest API, backup directories | `/wp-content/plugins/`, `/xmlrpc.php`, `/wp-json/wp/v2/`, etc. |
| **CGI Probes** | Legacy CGI script discovery | `/cgi-bin/`, `.cgi`, `.fcgi`, etc. |
| **Scanner Tools** | 30+ scanner/user-agent signatures, automated tooling | `sqlmap`, `nuclei`, `gobuster`, `ffuf`, `wpscan`, `masscan`, `hydra`, `metasploit`, `shodan`, etc. |

Output example:

```
  - 192.168.1.100     15 malicious requests
       [sql_injection] SQL injection attempt GET /search?id=1' OR '1'='1
       [scanner] Scanner / automated tool detected GET /admin
```

> **Guard mode** (`caddy-analyze guard`) extends detection with automatic firewall blocking — blocks offending IPs via `iptables`, Docker `DOCKER-USER` chain, or `nftables` depending on the environment. **Auto-detection** selects the right backend: when Docker containers with Caddy are found, rules are applied to both `INPUT` and `DOCKER-USER` chains so traffic is blocked regardless of network path. Uses a **sliding window** (per-IP, per-second buckets) so attackers cannot evade limits by straddling a tick boundary. Supports audit logging (`--audit-log`), state persistence across restarts (`--state-file`), an IP allowlist (`--never-block` / `--never-block-file` or `whitelist` command), distributed-scan defense (`--subnet-limit`), RPS anomaly alerting (`--rps-anomaly`), and `--trust-forwarded` for deployments behind a reverse proxy/CDN. Pattern-detection blocks are filtered by confidence via `--detect-confidence` (default 8, `0` disables). **Blocklist feeds** (Spamhaus DROP, FireHOL, CINS, Tor, Emerging Threats, AbuseIPDB, NetAPI honeypot) trigger immediate blocks via a CIDR trie; `--country-block CN,RU,IR` blocks by GeoIP country code.

### Automatic self-ban protection

Guard protects its server's interface and public egress IPs by default (`--protect-self=true`). This covers requests from the same home router/NAT even when its public IP changes. Addresses are discovered at startup, refreshed every 30 seconds, and checked again **before every new ban**. Thresholds, pattern detection, feeds, country rules, and subnet bans cannot block a discovered server address. Existing tracked bans covering it are removed from the firewall and saved state; old addresses stop being exempt after a successful refresh.

Public IPv4/IPv6 discovery uses direct HTTPS requests to ipify, with icanhazip as a fallback, for address families present on the server. Discovery ignores HTTP proxy settings and never derives trusted addresses from request headers or access logs. If discovery fails at startup, guard refuses to start; later failures suspend new bans until discovery recovers. Existing bans for other addresses remain in place. `--dry-run` simulates protection and cleanup without changing the firewall or state.

Each discovery request has a 4-second timeout, with a 10-second overall limit. A failure in any required address family, including configured IPv6 without working Internet connectivity, fails the entire discovery. Before-ban lookups are synchronous, so discovery adds latency to ban decisions. For restricted-network or fixed-IP deployments, disable these checks explicitly:

```bash
sudo caddy-analyze guard /var/log/caddy/access.log \
  --protect-self=false --never-block 203.0.113.10
```

Replace `203.0.113.10` with the trusted server or administrator IP. On a remote VPS, the administrator's home/mobile IP is usually different from the server's IP and must be allowlisted separately. With shared NAT, every client arriving from the protected public IP receives the same exemption. Server addresses are kept in memory, not added to the whitelist file; whitelist file changes are reloaded automatically every 30 seconds.

Discovery errors at startup and during operation include the instruction to restart with `--protect-self=false` to disable server IP checks. Offline installations can disable discovery with this flag and supply an explicit `--never-block` list. Protection applies to this guard, not Fail2Ban or explicit manual `block` commands. Clients using another public connection, or another device's distinct IPv6 address, still need their own whitelist entry. With multiple WAN routes, run guard on the same egress path as the processes you want to protect.

---

Guard checks thresholds every second by default (`--eval-interval`), capped at
`--window`. The counting window and its reset cadence remain independent of the
evaluation interval. Successful bans consume the evidence that caused them, so
old traffic cannot trigger another ban after expiry; failed bans retain their
evidence for retry. Anomaly RPS uses actual elapsed sample time, including delays
from firewall operations.

### Progressive bans (opt-in)

```bash
sudo caddy-analyze guard /var/log/caddy/access.log \
  --ban-escalation --ban-reset-after 30d --max-ban-duration 168h
sudo caddy-analyze guard offenders
sudo caddy-analyze guard offender show 203.0.113.10
sudo caddy-analyze guard offender reset 203.0.113.10
sudo caddy-analyze unban 203.0.113.10 --reset-offenses
```

The first successful automatic ban uses `--duration` (default 10m). Repeat bans
use at least 1h, 24h, then 168h; the base duration is never reduced except by
`--max-ban-duration`, which caps every level. History resets after 30 days without
another successful ban; `--ban-reset-after` also accepts Go durations such as
`720h`. Escalation requires a finite positive `--duration` and a non-empty
`--state-file`. It applies to all firewall backends, feed/country matches, and
subnet bans. Failed or allowlisted decisions do not count as offenses.

History survives restarts in `<state-file>.offenders/`, with an atomic, private
JSON file per IP/CIDR. Active-ban state remains backward-compatible and stores
optional duration metadata so unblock audits retain the effective duration even
after a restart or history reset. Legacy entries without metadata fall back to
the configured base duration. Back up both locations. Expired history is ignored
and pruned during guard ticks.
Use the same `--state-file` on history commands when overriding its default.
Run only one guard per state file. A history reset is read before the next ban
and does not remove an active ban; manual `unban` preserves history unless
`--reset-offenses` is given. As with existing manual unban state synchronization,
restart a running guard after a manual unban to synchronize its in-memory bans.
`--dry-run` reads existing history but simulates new offenses only in memory.
History I/O errors are reported; corrupt history is never overwritten and the
base ban still protects the server, capped by `--max-ban-duration`.

## Quick Start

```bash
# Diagnose installation and runtime settings without changing the system
caddy-analyze doctor
caddy-analyze doctor --json --log /var/log/caddy/access.log

# Set default log source once (persistent config)
caddy-analyze config /var/log/caddy/access.log

# Analyze with full security detection
caddy-analyze --detect

# Top-N metric inspector
caddy-analyze top ip
caddy-analyze top country
caddy-analyze top city
caddy-analyze top asn

# Parallel parsing while preserving input order
caddy-analyze --workers 4 --detect /var/log/caddy/access.log

# Real-time streaming with filters
caddy-analyze tail --ip 10.0.0.0/8 --no-bots docker://my-caddy

# Real-time streaming with inline threat detection
caddy-analyze tail --detect docker://my-caddy

# Generate standalone HTML report
caddy-analyze -f html -o report.html --detect

# Compare two log files for regressions
caddy-analyze diff before.log after.log

# Save a reusable baseline, then fail on regressions above 5%
caddy-analyze baseline save --output baseline.json production.log
caddy-analyze --against baseline.json --threshold 5 production.log

# Launch interactive TUI dashboard
caddy-analyze --watch
# Press 6 for the domains receiving the most requests

# Manage blocklist feeds (10 defaults: Spamhaus, FireHOL, CINS, Tor, ET, AbuseIPDB, NetAPI)
caddy-analyze blocklist refresh
caddy-analyze blocklist list
caddy-analyze blocklist init --no-default-blocklists --blocklist-config mylist.json

# Real-time guard with blocklist + country-block
sudo caddy-analyze guard --country-block CN,RU,IR docker://my-caddy
```

The default `netapi-honeypot` feed is provided by
[NetAPI](https://netapi.com/compromised-ips/) under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). `tor-exit-nodes-v6` is
[InternetData](https://github.com/internetdata/tor-ip-database)'s, under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).

The baseline is a versioned JSON file containing the analyzed HTTP and
operational aggregates plus creation time, tool version, sources, filters,
and detection metadata. `--against` applies the current filters and exits
with status 1 when 5xx errors, average latency, or operational errors rise,
or requests-per-second falls, by more than `--threshold` percent. Newly
failing HTTP paths also fail the comparison. `--format table|json|csv` is
supported for comparison output; malformed files, unsupported schema versions,
directories, and symlinks are rejected.

---

## Why caddy-analyzer?

Caddy v2 uses a **structured JSON log format** that differs from the Common/Combined Log Format used by Apache, Nginx, and most log analysis tools. Generic tools like `goaccess`, `lnav`, or `grep`/`awk` pipelines cannot parse Caddy's nested schema out of the box.

| Capability | caddy-analyzer | goaccess | lnav | grep/awk |
|---|---|---|---|---|
| Caddy v2 JSON native | ✅ | ❌ | ❌ | ❌ |
| Security threat detection (26 categories) | ✅ | ❌ | ❌ | ❌ |
| Dual-pass evasion-resistant detection | ✅ | ❌ | ❌ | ❌ |
| Real-time firewall guard (iptables) | ✅ | ❌ | ❌ | ❌ |
| Per-IP suspicious request details | ✅ | ❌ | ❌ | ❌ |
| Comparative diff engine (RPS, 5xx, latency) | ✅ | ❌ | ❌ | ❌ |
| TUI dashboard with live streaming | ✅ | ✅ | ✅ | ❌ |
| Standalone HTML reports | ✅ | ✅ | ❌ | ❌ |
| Multi-source (Docker, K8s, journalctl) | ✅ | ❌ | ✅ | ❌ |
| CIDR filtering | ✅ | ❌ | ❌ | ❌ |
| Traffic classifier (crawler vs human) | ✅ | ❌ | ❌ | ❌ |

---

## Features

| Area | Capability |
|---|---|
| **Parsing** | Native Caddy v2 structured JSON — no regex, no config required |
| **Security** | 26 attack categories: SQLi, NoSQLi, XSS, SSTI, SSRF, RCE, path traversal/LFI, LFI wrapper abuse, GraphQL introspection, Log4j/JNDI, XXE/XInclude, open redirect, LDAP injection, XPath injection, CRLF injection, prototype pollution, SSI injection, UA rotation, JWT abuse, object enumeration (BOLA/IDOR), beaconing (C2), sensitive file probes, WordPress probes, CGI probes, admin probes, scanner tools |
| **Detection Accuracy** | Dual-pass engine: URL-unescaped + raw URI matching catches multibyte-encoded and double-encoded bypass attempts. Confidence scoring (1-10) per detection. LRU IP eviction (100K cap) bounds memory on huge logs |
| **Firewall** | `guard` daemon auto-blocks malicious IPs via `iptables` with configurable thresholds, ban duration, audit logging, state persistence (survives restarts), IP allowlist, `block`/`unban` state sync, 10 default blocklist feeds (Spamhaus, FireHOL, CINS, Tor, ET, AbuseIPDB, NetAPI) with CIDR-trie lookup, and `--country-block` GeoIP filtering |
| **Threat Intel** | Offline GeoIP enrichment (MaxMind GeoLite2 / DB-IP mmdb, no API key) with auto-download of Country, ASN, and City databases. `top country` / `top city` / `top asn` dimensions. Country, city, coordinates, and heatmap sections in HTML reports. Auto-discovery in cwd, `~/.config/caddy-analyzer/`, `/var/lib/caddy-analyzer/`, `/usr/share/GeoIP/` |
| **Traffic Analysis** | Classifies human users vs crawlers (Googlebot, Bingbot, Yandex, DuckDuckBot, GPTBot, ClaudeBot, Bytespider, CCBot, Amazonbot, and others) and automated scrapers |
| **Diff Engine** | Side-by-side comparison of two log files detecting 5xx spikes, RPS shifts, and latency regressions |
| **Baselines** | Versioned JSON snapshots via `baseline save`; `--against` compares HTTP and operational statistics and returns a non-zero exit status when a regression exceeds `--threshold` |
| **Diagnostics** | Read-only `doctor` reports for configuration, logs, firewall access, GeoIP and cache; `--json` supports automation and critical failures return a non-zero exit code |
| **TUI Dashboard** | 9-tab Bubbletea/Lipgloss interface with live streaming, security alerts, top IPs/paths/domains, GeoIP country/ASN, and operational (non-HTTP) events |
| **HTML Reports** | Standalone dark-mode single-file HTML reports for sharing with your team |
| **Data Sources** | Local files, stdin, Docker (`docker://`), Kubernetes (`k8s://`), systemd journalctl (`journalctl://`) |
| **Filtering** | Supports CIDR, status classes, methods, path globs, and GeoIP country/ASN. In one-shot analysis, entry filters switch plain `table` output on stdout to a listing when `--detect` is off |
| **Performance** | `--workers N` parallelizes parsing while preserving input order for stateful detection and aggregation. `0` uses the available CPU count |

---

## Explain detection rules

```bash
caddy-analyze rules test '/search?q=example'
caddy-analyze rules test --header 'User-Agent: sqlmap'
caddy-analyze rules test --custom-patterns rules.json --url 'https://example.org/search?q=example'
caddy-analyze --detect --explain access.log
```

`rules test` analyzes a single request target and optional headers locally without sending a request. Both commands show the winning rule per detection category, its rule ID, the matching field and text, normalization stages, confidence, severity, and available MITRE ATT&CK IDs. Behavioral detections explain the request history rather than naming a signature.

`--explain` is available in one-shot analysis and writes to stderr, leaving the report unchanged. Request bodies aren't available in Caddy access logs. Authorization and cookie headers are redacted, but URLs and other headers may still contain sensitive data; review the output before sharing.

### Detection exceptions

Use the `suppress` array in `caddy-analyzer.json` or `~/.config/caddy-analyzer/config.json`, or pass a standalone YAML/JSON file to `--suppression-file`. Standalone rules are appended to inline rules; the first matching exception supplies the audit reason.

```yaml
suppress:
  - category: scanner
    host: api.example.com
    path: /internal/search/*
    ip: 192.0.2.0/24
    reason: approved internal automation
```

```bash
caddy-analyze suppress validate suppression.yaml
caddy-analyze --suppression-file suppression.yaml suppress list
head -n 1 access.log | caddy-analyze --suppression-file suppression.yaml suppress test -
caddy-analyze --suppression-file suppression.yaml --detect --show-suppressed access.log
```

Use `rule` for a specific signature ID printed by `rules test` or `--detect --explain`, or `category` for a detection type. Request filters are combined with AND: `host` matches the hostname without its port, `path` is a case-sensitive glob over the raw path without its query string (`*` matches within a single segment), `ip` is an address or CIDR, and `method`, `user_agent` and `status` match exact values. A rule with no request filters requires `global: true`. Invalid selectors or filter names prevent the configuration from loading.

Suppressed detections do not count as actionable or trigger detection-based Guard bans or notifications. Independent Guard protections (request and status thresholds, IP feeds and country rules) still apply. Matching authentication requests are excluded from the relevant behavioral scenario's evidence. `--show-suppressed` adds a separate count and up to 50 samples to local reports; the samples omit raw match evidence, headers and query strings and are never exported to remote backends.

## Real-Time Threat Detection (`tail --detect`)

The `tail` subcommand accepts `--detect` (`-d`) to run the full detection engine on every streamed entry, inline:

```bash
caddy-analyze tail --detect docker://my-caddy
caddy-analyze tail -d --ip 10.0.0.0/8 /var/log/caddy/access.log
caddy-analyze tail --detect --defang journalctl://
```

Suspicious entries are highlighted with **zero visual noise**:

- The client **IP** is colored by the highest-severity detection on that entry:
  - **Critical / High** — bright red (bold)
  - **Medium** — amber
  - **Low** — olive
- After the User-Agent info, a dim `→` arrow is followed by the **attack types** in severity color:

```
2026-10-08 21:06:07  404 WARN  GET /cms/gather/getArticle  (1.71 KB, 2.27ms) - 2.58.137.2 [macOS/Safari] → XSS · RCE
2026-10-08 21:06:07  404 WARN  GET /wp-content/plugins/restropress/readme.txt  (9 B, 73µs) - 2.58.137.2 [Linux/Firefox] → WP
2026-10-08 21:06:06  200 OK  GET /  (3.04 KB, 5.95ms) - 2.58.137.2 [macOS/Firefox]
```

Clean entries look identical to `tail` without `--detect` — no markers, no badges, no extra lines. Works with `--defang` for safe IOC sharing.

The default tail table and filtered listings show `YYYY-MM-DD HH:MM:SS` for HTTP requests and operational events.

Use `tail --show-host` to show the request's `Host` header (including its port when present) on access log lines. This is useful when tailing multiple virtual hosts: `caddy-analyze tail --detect --show-host /var/log/caddy/*.log`.

Use `tail -f json` for one JSON object per line or `tail -f csv` for a header followed by streamed rows. Both include access and operational events, use RFC 3339 timestamps, and always include the host field for access entries.

> **Note:** `--detect` is a local flag on `tail` (not the root-level `--detect`). Run `caddy-analyze tail --help` for details.

---

## Progress Bar

When stderr is a terminal, one-shot analysis shows a percentage when it can count the input lines in advance. Streaming sources, `top`, and `diff` use a spinner. Redirecting stderr to a file or pipe disables progress output.

---

## Installation

Go **1.27.5 or newer** is required for `go install` or building from source. Official binaries and Docker images are built with Go 1.27.5 and do not require a local Go toolchain.

```bash
# Linux / macOS
curl -sSfL https://raw.githubusercontent.com/lenny-ts/caddy-analyzer/main/install.sh | bash

# Windows (PowerShell)
iwr -useb https://raw.githubusercontent.com/lenny-ts/caddy-analyzer/main/install.ps1 | iex

# Go toolchain
go install github.com/lenny-ts/caddy-analyzer/cmd/caddy-analyze@latest

# Docker
docker run --rm -v /var/log/caddy:/logs ghcr.io/lenny-ts/caddy-analyzer /logs/access.log
```

### Keeping up to date

Once installed, self-update with signature verification (cosign keyless + SHA256, fail closed):

```bash
caddy-analyze update                     # install the latest verified release
caddy-analyze update --check             # report availability only
caddy-analyze update --version v0.12.0   # pin an exact release
sudo caddy-analyze update                # when the binary is in a root-owned path
```

For v0.9.0, validate the whitelist before restarting guard: invalid selected files
now stop startup. Back up active-ban state and any `.offenders/` history.
Progressive bans and authentication-abuse rules remain opt-in; NetAPI is enabled
by default. See the [v0.9.0 upgrade steps](https://github.com/lenny-ts/caddy-analyzer/blob/v0.9.0/release-notes-v0.9.0.md#upgrade-notes).

### Local Docker and Kubernetes demos

The repository includes a safe, file-based Compose demo. It mounts the sample
logs read-only, drops all capabilities, and does not mount the Docker socket:

```bash
docker compose up --build
```

The Helm chart is under [`deploy/helm/caddy-analyzer`](deploy/helm/caddy-analyzer)
and reads a log file from a PVC when `logVolume.existingClaim` is set. Its
default `emptyDir` is intentionally empty; configure a PVC or an explicit
host path before deploying against real logs. The chart creates no Service,
ServiceAccount, or RBAC objects because the analyzer is a CLI and does not
call the Kubernetes API.

The analyzer has no HTTP health endpoint. Helm's optional liveness probe only
checks that the process is alive, not that a log exists or that analysis is
progressing. Docker socket access is disabled by default; enabling
`dockerSocket.enabled` is an explicit, trusted-local-demo opt-in and grants
control over the Docker daemon.

---

## Behavioral authentication-abuse detection

Enable in `caddy-analyzer.json` (or `~/.config/caddy-analyzer/config.json`):

```json
{
  "behavioral_detection": {
    "auth_abuse": {
      "enabled": true,
      "block": false,
      "endpoints": ["/login", "/api/login", "/wp-login.php"],
      "failure_statuses": [401, 403],
      "brute_force": {"failures": 10, "window": "1m"},
      "credential_stuffing": {"failures": 20, "unique_uas": 5, "window": "1m"},
      "password_spray": {"failures": 100, "unique_ips": 20, "window": "5m"}
    }
  }
}
```

Use `--detect` for reports and tail, or run `guard` for audit alerts.
Endpoints are exact, case-sensitive decoded paths (query strings ignored),
separated by request host. Failure statuses must be 400–599. Omitted scenarios
use the defaults above; disable one with `"failures": 0` and its `"window"`.
Windows must be positive and at most 24h. Each failure threshold is at most
100,000; distinct-IP/UA thresholds must be between 2 and that failure threshold.

All categories are **suspected** abuse, high severity (confidence 7), not proof
of compromised accounts. Credential stuffing uses failed requests plus distinct
User-Agents; usernames/passwords are not extracted. Spraying is an aggregate
alert, shown under `aggregate` in reports, never an individual-IP ban.
Reports include failure counts, endpoint, window, status codes and distinct
IP/UA counts. Offline windows use log timestamps; Guard uses receipt time and
retains evidence across its normal window resets.

`"block": true` opts Guard into blocking per-IP brute-force/stuffing detections,
with the existing allowlist, self-IP protection, dry-run and ban lifecycle.
It is independent of `--detect-confidence`. Existing `--auth-limit` remains a
separate 401/403 threshold across **all** paths; set it to `0` if only the new
endpoint-scoped behavior is wanted. Other Guard blocking rules remain active.
At most 100,000 failures are retained per enabled scenario (300,000 with all
three enabled). Counts and distinct User-Agents remain exact within that budget;
when a scenario's budget is full, each new failure evicts the oldest retained
one (earliest arrival breaks timestamp ties), so a new IP is still counted
during a flood from another. Failures older than everything retained are
dropped instead. Guard logs each evaluation in
which evidence was evicted (`auth_abuse evidence budget full`); while that is
happening, counts for the oldest part of the window are a lower bound. Each
scenario expires its own rolling window independently.

## Documentation

The full documentation is available at **[lenny-ts.github.io/caddy-analyzer](https://lenny-ts.github.io/caddy-analyzer/)**. Use the focused pages below when you need a specific workflow:

| Need | Start here |
|---|---|
| Diagnose an installation or plan an upgrade | [Troubleshooting](https://lenny-ts.github.io/caddy-analyzer/guide/troubleshooting.html#doctor) and [GitHub Releases](https://github.com/lenny-ts/caddy-analyzer/releases) |
| Install and run your first analysis | [Quickstart](https://lenny-ts.github.io/caddy-analyzer/quickstart.html) |
| Configure sources and defaults | [Configuration guide](https://lenny-ts.github.io/caddy-analyzer/guide/configuration.html) |
| Connect files, Docker, Kubernetes, or journalctl | [Log sources](https://lenny-ts.github.io/caddy-analyzer/sources.html) |
| Find a flag or subcommand | [CLI reference](https://lenny-ts.github.io/caddy-analyzer/reference/cli.html) |
| Understand detections and MITRE/Sigma output | [Threat engine](https://lenny-ts.github.io/caddy-analyzer/security.html) |
| Run firewall protection safely | [Guard reference](https://lenny-ts.github.io/caddy-analyzer/subcommands-guard.html) |
| Browse all guides and references | [Documentation index](https://lenny-ts.github.io/caddy-analyzer/) |

<details>
<summary><strong>Command Reference</strong></summary>

```
caddy-analyze [flags] [source...]

Subcommands:
  tail                         Stream logs as a colorized table, JSON Lines, or CSV
  top <dimension>              Top-N metric inspector (path, ip, ua, status, method, host, bandwidth, country, city, asn)
  diff <baseline> <target>     Compare two log files
  baseline save                Save a versioned analysis baseline
  doctor                       Diagnose installation and runtime problems
  rules test                   Inspect detection rule matches
  suppress                     List, test, or validate detection exceptions
  guard                        Auto-block malicious IPs via iptables
  blocklist <action>           Manage blocklist feeds (refresh, list, config, init)
  export-sigma                 Export detection rules as Sigma YAML (23 rules, MITRE ATT&CK tagged)
  config                       Manage default log source configuration
  block <ip...>                Manually block IP via iptables (--audit-log)
  unban <ip...>               Remove IP block from iptables (--all, --list, --audit-log)
  whitelist                    Manage the never-block list (--add, --remove, --list, --init)
  update                       Download and install a verified release
```
</details>

<details>
<summary><strong>Flags Reference</strong></summary>

Remote formats send one aggregated report document per emitted report, not the
individual access-log entries. Elasticsearch and OpenSearch use the Bulk API;
Loki receives the same JSON report as one log line. In `--follow` and
`--interval`, each window is flushed synchronously, and a failed push is
returned as a command error.

| Flag | Short | Default | Description |
|---|---|---|---|
| `--detect` | `-d` | `false` | Enable security threat detection |
| `--explain` | | `false` | Explain one-shot detection matches on stderr (requires `--detect`) |
| `--show-suppressed` | | `false` | Include suppression audit details in local `--detect` reports |
| `--suppression-file` | | `""` | Append detection exceptions from a standalone YAML or JSON file |
| `--show-host` | | `false` | Show the logged request's `Host` header in the `tail` table |
| `--format` | `-f` | `table` | Output format: `table`, `json`, `csv`, `html`, `elasticsearch`, `opensearch`, `loki` |
| `--output` | `-o` | `""` | Write report to file |
| `--remote-url` | | `""` | HTTP endpoint for Elasticsearch/OpenSearch bulk or Loki push |
| `--remote-index` | | `caddy-analyzer` | Elasticsearch/OpenSearch index |
| `--remote-user/password` | | `""` | HTTP Basic authentication |
| `--remote-token` | | `""` | HTTP Bearer token authentication |
| `--remote-batch-size` | | `100` | Aggregated documents per request |
| `--remote-retries` | | `3` | Retries after the first request |
| `--remote-backoff` | | `250ms` | Initial exponential retry delay |
| `--remote-timeout` | | `10s` | HTTP request timeout |
| `--watch` | `-w` | `false` | Launch 9-tab interactive TUI dashboard (Summary, Realtime, Security, Top IPs/Paths/Domains, User Agents, Geo, Operational) |
| `--top` | `-t` | `10` | Max top entries in tables (0 disables) |
| `--workers` | | `0` | Parallel parsing workers. `0` uses the available CPU count |
| `--from` | | `""` | Time filter start (RFC3339 or relative: `5m`, `1h`, `2d`) |
| `--to` | | `""` | Time filter end (RFC3339) |
| `--interval` | `-i` | `""` | Periodic aggregation |
| `--follow` | `-F` | `false` | Emit a report on the next entry after about 5 seconds; no report is emitted while idle |
| `--slow` | | `""` | Filter requests slower than duration |
| `--ip` | | `""` | Filter by client IP or CIDR subnet |
| `--exclude-ip` | | `""` | Exclude IP or CIDR subnet |
| `--country` | | `""` | Keep only entries from these ISO 3166-1 country codes, e.g. `IT,US` (case-insensitive). Requires GeoIP mmdb |
| `--exclude-country` | | `""` | Drop entries from these ISO 3166-1 country codes. Unresolved entries are kept. Requires GeoIP mmdb |
| `--asn` | | `""` | Keep only entries from these autonomous system numbers, e.g. `12345,67890`. Requires GeoIP mmdb |
| `--exclude-asn` | | `""` | Drop entries from these autonomous system numbers. Unresolved entries are kept. Requires GeoIP mmdb |
| `--status` | `-s` | `""` | Filter by status code(s) |
| `--method` | `-m` | `""` | Filter by HTTP method |
| `--path` | `-p` | `""` | Filter by path glob |
| `--2xx` | | `false` | Filter 2xx responses |
| `--3xx` | | `false` | Filter 3xx responses |
| `--4xx` | | `false` | Filter 4xx responses |
| `--5xx` | | `false` | Filter 5xx responses |
| `--errors-only` | `-e` | `false` | Filter errors only |
| `--no-bots` | | `false` | Exclude bot/crawler traffic |
| `--bots-only` | | `false` | Include only bot traffic |
| `--level` | | | Filter operational (non-HTTP) events by level: `error`, `warn`, `info`, `debug`. Repeatable or comma-separated |
| `--ops-only` | | `false` | Show only operational (non-HTTP) log events, hiding HTTP access entries |
| `--grep` | | `""` | Regex search across URI, User-Agent, IP, Host (invalid pattern falls back to substring) |
| `--compact` | `-c` | `false` | Compact output mode |
| `--defang` | | `false` | Defang IPs and URLs in output (`.` → `[.]`, `http://` → `hxxp://`) for safe sharing |
| `--trust-forwarded` | | `false` | Trust `X-Forwarded-For` / `X-Real-IP` for client IP (use behind a reverse proxy/CDN) |
| `--max-cardinality` | | `100000` | Max distinct keys tracked per counter (paths, IPs, UAs). `0` = unlimited |
| `--ua-rotation` | | `10` | Distinct User-Agents from one IP before scanner/rotation heuristic fires |
| `--host` | | `""` | Filter by request host (substring match, case-insensitive) |
| `--max-latency` | | `""` | Filter requests faster than duration (counterpart to `--slow`) |
| `--min-size` | | `""` | Filter responses at least this size (bytes, or `k`/`mb`/`gb` suffix) |
| `--max-size` | | `""` | Filter responses at most this size (bytes, or `k`/`mb`/`gb` suffix) |
| `--namespace` | `-n` | `""` | Kubernetes pod namespace |
| `--audit-log` | | `/var/log/caddy-analyzer-audit.jsonl` | JSON-lines audit log of block/unblock/anomaly actions (guard/block/unban). Empty to disable |
| `--audit-syslog` | | `""` | Send audit events to a syslog UDP address (guard/block/unban) |
| `--webhook-url` | | `""` | Asynchronous notification endpoint; use with `--webhook-provider` (`generic`, `slack`, `discord`, `pagerduty`) |
| `--pagerduty-routing-key` | | `""` | PagerDuty Events API routing key; never included in diagnostics |
| `--audit-timeout` / `--audit-retries` | | `5s` / `2` | Per-delivery timeout and bounded retries (maximum 5) |
| `--audit-rate-limit` | | `0` | Minimum interval between notifications for the same IP; `0` disables |
| `--state-file` | | `/var/lib/caddy-analyzer/blocked.json` | Persist blocked-IP state across restarts (guard/block/unban). Empty to disable |
| `--ban-escalation` | | `false` | Enable persistent progressive bans for repeat offenders (guard) |
| `--eval-interval` | | `1s` | How often to evaluate guard thresholds, capped at `--window` |
| `--ban-reset-after` | | `30d` | Forget offender history after this period; accepts days or Go durations (guard) |
| `--max-ban-duration` | | `168h` | Cap all progressive ban levels (guard) |
| `--reset-offenses` | | `false` | Also forget history when manually unbanning an IP (unban) |
| `--never-block` | | `""` | Comma-separated IPs/CIDRs that should never be blocked (guard) |
| `--never-block-file` | | `""` | File with IPs/CIDRs (one per line, `#` comments) to never block (guard) |
| `--protect-self` | | `true` | Automatically protect the server's interface and public egress IPs, including dynamic addresses (guard) |
| `--detect-confidence` | | `8` | Min confidence (1-10) for pattern-detection blocking (guard). `0` disables |
| `--subnet-limit` | | `0` | Block a /24 when its combined requests exceed this (guard). `0` disables; distributed-scan defense |
| `--rps-anomaly` | | `0` | Alert when current RPS exceeds this factor over the EWMA baseline (guard). `0` disables; e.g. `5` = 5× spike |
| `--cred-stuffing-limit` | | `0` | Alert when N distinct IPs fail auth on the same path (guard). `0` disables |
| `--geoip-db` | | `""` | Path to GeoIP mmdb file (MaxMind GeoLite2 or DB-IP). Auto-discovers if empty |
| `--no-auto-download` | | `false` | Disable automatic download of GeoLite2 mmdb on first run |
| `--country-block` | | `""` | Comma-separated ISO country codes to block immediately (guard, e.g. `CN,RU,IR`). Requires GeoIP mmdb |
| `--firewall-backend` | | `auto` | Firewall backend: `auto`, `iptables`, `docker`, `nftables`, `hybrid`. Auto detects Docker/nftables |
| `--no-blocklist` | | `false` | Disable blocklist feed checking (guard) |
| `--blocklist-refresh` | | `6h` | Background refresh interval for cached blocklist feeds (guard). Min `1h`; `0` disables |
| `--cache-dir` | | `~/.cache/caddy-analyzer/blocklists` | Directory for cached blocklist files (guard, blocklist) |
| `--no-default-blocklists` | | `false` | Disable default feeds (blocklist). Use with `--blocklist-config` for custom-only |
| `--blocklist-config` | | `""` | Path(s) to JSON file(s) with extra blocklist sources (blocklist). Format: `[{"name":"x","url":"y"}]` |
| `--blocklist-remove` | | `""` | Named sources to remove from the configuration (blocklist) |
| `--version` | `-v` | `false` | Print version and exit |
</details>

---

## Performance

The detector normalizes input once, checks relevant markers before running eligible regular expressions, and uses substring matching for literal-only signatures. It tracks up to 100,000 client IPs by default; the GeoIP cache defaults to 50,000 entries.

Run the repository benchmarks on your own hardware:

```bash
go test -run '^$' -bench . -benchmem ./pkg/parser ./pkg/analysis
```

## Sample Logs & Test Fixtures

The repository includes two Caddy v2 JSONL fixtures for trying detection, reports, and comparisons without a running Caddy server. Their client IPs use **TEST-NET** ranges (RFC 5737): `192.0.2.0/24` and `203.0.113.0/24` represent benign clients, and `198.51.100.0/24` represents simulated attackers.

| File | Lines | Size | Purpose |
|---|---|---|---|
| `testdata/sample.log` | 68 | ~33 KB | One curated entry per detection category plus a benign baseline — verifies all 26 categories fire |
| `testdata/large.log` | ~50,000 | ~27 MB | Realistic 24h mixed traffic (~95% benign, ~5% malicious cycling all 26 categories) — throughput demos |

### Using the fixtures

```bash
# Curated sample: confirm all 26 detection categories fire
caddy-analyze --detect testdata/sample.log

# Inline-detect view on the curated sample (colorized stream)
caddy-analyze tail -d - < testdata/sample.log

# JSON output of detections, keyed by IP
caddy-analyze --detect -f json testdata/sample.log

# Larger fixture with detection enabled
caddy-analyze --detect testdata/large.log

# Standalone HTML report from the curated fixture
caddy-analyze -f html -o report.html --detect testdata/sample.log

# Diff the two fixtures to see how an attacker stands out from benign load
caddy-analyze diff testdata/sample.log testdata/large.log
```

### Regenerating the fixtures

Both files are produced by a single Python script with no third-party dependencies (stdlib only):

```bash
python3 testdata/generate.py            # regenerate both sample.log and large.log
python3 testdata/generate.py --sample  # only sample.log
python3 testdata/generate.py --large   # only large.log
```

The generator writes its output next to itself (always into `testdata/`, regardless of the current working directory). `sample.log` is deterministic — one entry per detection category in a fixed order, so its line count and content are stable across runs. `large.log` uses a seeded RNG for the benign background traffic, so re-running the script produces a byte-identical file too. Timestamps are anchored at epoch `1785148418.0` (2026-08-20) and match the fixtures used by `parser_test.go`.

The script is the source of truth for these fixtures — please don't hand-edit the `.log` files. If you want a different mix (e.g. more attack traffic, a different time window, a larger volume), edit `testdata/generate.py` and re-run it.

---

## Development

```bash
git clone https://github.com/lenny-ts/caddy-analyzer.git
cd caddy-analyzer
go build ./cmd/caddy-analyze
go test ./...
```

PRs and issues are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).


## Contributors

<p align="center">
  <a href="https://github.com/lenny-ts/caddy-analyzer/graphs/contributors">
    <img src="https://contrib.rocks/image?repo=lenny-ts/caddy-analyzer" alt="Contributors" />
  </a>
</p>

## License

MIT License — see [LICENSE](LICENSE) for details.
