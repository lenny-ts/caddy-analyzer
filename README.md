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

See the [installation guide](https://lenny-ts.github.io/caddy-analyzer/installation.html)
for Windows, Docker, Go, and prebuilt archives.

Try it with the sample log, no Caddy server needed:

```bash
curl -fsSL https://raw.githubusercontent.com/lenny-ts/caddy-analyzer/main/testdata/sample.log -o sample.log
caddy-analyze sample.log
caddy-analyze --detect sample.log
```

The traffic report shows request rates, status codes, and top paths. The
`--detect` report groups suspicious requests by IP.

Replace `sample.log` with your own JSON access log or use
[Docker, Kubernetes, journald, or stdin](https://lenny-ts.github.io/caddy-analyzer/sources.html).
Run `caddy-analyze config /path/to/access.log` to save a default source.

## Common tasks

```bash
# Save an HTML report you can open in a browser
caddy-analyze --detect -f html -o report.html sample.log

# Watch live traffic from a Caddy container named "caddy"
caddy-analyze --watch docker://caddy

# Compare request rates, errors, and latency between two logs
caddy-analyze diff before.log after.log
```

For filters, baselines, and export formats, see the
[CLI reference](https://lenny-ts.github.io/caddy-analyzer/reference/commands.html).
If your setup isn't working, start with `caddy-analyze doctor`.

## Automatic blocking on Linux

Try Guard against your live Caddy log before enabling firewall changes:

```bash
caddy-analyze guard /var/log/caddy/access.log --dry-run
```

Dry-run shows what Guard would block. Running without `--dry-run` changes
firewall rules; read the [Guard guide](https://lenny-ts.github.io/caddy-analyzer/subcommands-guard.html)
for setup and how to allowlist your own IP.

Default feeds include the [NetAPI honeypot list](https://netapi.com/compromised-ips/)
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) and
[InternetData's Tor IPv6 exit-node list](https://github.com/internetdata/tor-ip-database)
([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)).

## Development

From a checkout with Go 1.27.5 or later:

```bash
go build ./cmd/caddy-analyze
go test ./...
```

[Contributing](CONTRIBUTING.md) · [Contributors](https://github.com/lenny-ts/caddy-analyzer/graphs/contributors) · [MIT license](LICENSE)
