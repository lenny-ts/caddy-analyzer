# caddy-analyzer

`caddy-analyze` reads Caddy v2 JSON access logs and shows which paths get traffic,
where errors are coming from, and which requests look suspicious. You can scan an
existing log, follow traffic live, or run Guard on Linux to block offending IPs.

[Docs](https://lenny-ts.github.io/caddy-analyzer/) ·
[Italiano](https://lenny-ts.github.io/caddy-analyzer/it/) ·
[Releases](https://github.com/lenny-ts/caddy-analyzer/releases) ·
[Changelog](CHANGELOG.md) · [Terminal demo](assets/demo.gif)

## Quick start

Install on Linux or macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/lenny-ts/caddy-analyzer/main/install.sh | bash
```

Try it with the sample log, no Caddy server needed:

```bash
curl -fsSL https://raw.githubusercontent.com/lenny-ts/caddy-analyzer/main/testdata/sample.log -o sample.log
caddy-analyze sample.log
caddy-analyze --detect sample.log
```

The traffic report shows request rates, status codes, and top paths. The
`--detect` report groups suspicious requests by IP.

### Other ways to install

| If you use… | Install |
|---|---|
| Windows | Run the [PowerShell installer](https://lenny-ts.github.io/caddy-analyzer/installation.html#windows) or download a `.zip` from [Releases](https://github.com/lenny-ts/caddy-analyzer/releases/latest). |
| Go 1.27.5+ | `go install github.com/lenny-ts/caddy-analyzer/cmd/caddy-analyze@latest` |
| Docker | `docker run --rm -v "$PWD:/logs:ro" ghcr.io/lenny-ts/caddy-analyzer /logs/sample.log` |

The Docker example uses the `sample.log` downloaded above. The container runs
as a non-root user and needs read access to that file. Go is only required for
source builds and `go install`. For manual installs, see
[prebuilt archives and checksums](https://lenny-ts.github.io/caddy-analyzer/installation.html#binaries).
Once installed, `caddy-analyze update --check` checks for updates;
`caddy-analyze update` needs Cosign to verify the release before installing it.

## Use your own logs

Enable the [`log` directive](https://caddyserver.com/docs/caddyfile/directives/log)
for the Caddy site you want to monitor and keep the output in JSON. Give
`caddy-analyze` read access to the log, then save its path if you use it often:

```bash
caddy-analyze config /path/to/access.log
caddy-analyze --detect
```

The [source guide](https://lenny-ts.github.io/caddy-analyzer/sources.html) covers
file globs, stdin, `docker://`, `k8s://`, and `journalctl://`, including their
permissions. See the [configuration guide](https://lenny-ts.github.io/caddy-analyzer/guide/configuration.html)
for local and global config files. If a source won't open, start with
[`caddy-analyze doctor`](https://lenny-ts.github.io/caddy-analyzer/guide/troubleshooting.html#doctor).

## Common tasks

```bash
# Save an HTML report you can open in a browser
caddy-analyze --detect -f html -o report.html sample.log

# Watch live traffic from a Caddy container named "caddy"
caddy-analyze --watch docker://caddy

# Compare request rates, errors, and latency between two logs
caddy-analyze diff before.log after.log
```

- Use `tail --detect` to see detections as requests arrive, or follow the
  [baseline guide](https://lenny-ts.github.io/caddy-analyzer/guide/usage.html#baseline)
  to check for regressions in CI.
- The [detection guide](https://lenny-ts.github.io/caddy-analyzer/security.html)
  explains what gets flagged and where false positives come from. See the
  [CLI reference](https://lenny-ts.github.io/caddy-analyzer/reference/commands.html)
  for filters, JSON/CSV output, and Sigma export.

## Automatic blocking on Linux

Try Guard against your live Caddy log before enabling firewall changes:

```bash
caddy-analyze guard /var/log/caddy/access.log --dry-run
```

Guard reacts to requests already recorded in the log. It can block IPs based on
request thresholds, detections, and blocklist matches. Dry-run reports what would
be blocked without changing firewall rules or ban state.

Active blocking requires root and a supported Linux firewall backend.
Allowlist your administrator IP with `--never-block` before enabling it.
Guard's automatic server-IP protection requires direct outbound HTTPS and
doesn't automatically protect a remote administrator's IP. Enable
`--trust-forwarded` only if a trusted reverse proxy controls the forwarded headers.
See the [Guard guide](https://lenny-ts.github.io/caddy-analyzer/subcommands-guard.html)
for firewall backends, proxies, audit logs, and Prometheus metrics.

See [blocklist management](https://lenny-ts.github.io/caddy-analyzer/subcommands-blocklist.html)
to refresh or disable feeds. Default feeds include the
[NetAPI honeypot list](https://netapi.com/compromised-ips/)
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) and
[InternetData's Tor IPv6 exit-node list](https://github.com/internetdata/tor-ip-database)
([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)).

For deployment, see the [systemd example](https://lenny-ts.github.io/caddy-analyzer/installation.html#systemd)
or the [Helm chart](deploy/helm/caddy-analyzer).

## Development

From a checkout with Go 1.27.5 or later:

```bash
go build ./cmd/caddy-analyze
go test ./...
```

[Contributing](CONTRIBUTING.md) · [Contributors](https://github.com/lenny-ts/caddy-analyzer/graphs/contributors) · [MIT license](LICENSE)
