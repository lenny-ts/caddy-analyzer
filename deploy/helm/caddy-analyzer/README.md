# caddy-analyzer Helm chart

This chart runs the CLI in `tail --detect` mode and reads JSON-lines Caddy
access logs from a read-only mounted volume. It does not create a Service,
ServiceAccount or RBAC rules.

## Install

The default `emptyDir` is intentionally safe but contains no logs. Point the
chart at a PVC containing the logs:

```sh
helm upgrade --install caddy-analyzer ./deploy/helm/caddy-analyzer \
  --set logVolume.existingClaim=caddy-logs
```

For a local single-node demo, a host path can be used explicitly:

```sh
helm upgrade --install caddy-analyzer ./deploy/helm/caddy-analyzer \
  --set logVolume.hostPath=/var/log/caddy
```

The generated `caddy-analyzer.json` defaults to `/logs/access.log`. Override
it with `--set config.source=/logs/caddy_access.log` when needed.

## Probes and permissions

The default tail deployment uses an exec liveness probe that checks PID 1.
To use Guard's `/healthz`, `/readyz` and `/metrics`, use an image version that
supports `--metrics-listen` and opt in with a values file:

```yaml
image:
  tag: YOUR_GUARD_IMAGE_TAG
args:
  - guard
  - --dry-run
  - --no-blocklist
  - --protect-self=false
  - --state-file=
  - --audit-log=
metrics:
  enabled: true
  port: 9090
```

In this example Guard observes logs without changing the firewall. The
kubelet probes the pod IP, so the chart binds the metrics port to all pod
interfaces. Restrict access to that port with your pod network policy. The
chart does not create a Service. Disable either probe with
`livenessProbe.enabled` or `readinessProbe.enabled`.

The pod runs as non-root with all Linux capabilities dropped, a read-only root
filesystem, and no service-account token. Docker socket mounting is disabled
by default. `--set dockerSocket.enabled=true` is an explicit opt-in and gives
the pod control over the configured Docker daemon; use only for a trusted
local demo and review the resulting hostPath policy first.
