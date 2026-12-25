package guard

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

// Metrics collects process-lifetime Guard counters. Labels come from the
// configured detector and fixed block reasons, never from request data.
type Metrics struct {
	requests       atomic.Uint64
	errors         atomic.Uint64
	stateFailed    atomic.Bool
	firewallFailed atomic.Bool

	mu         sync.Mutex
	detections map[string]uint64
	suppressed map[string]uint64
	rules      map[string]uint64
	blocks     map[string]uint64
}

var escapeMetricLabel = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func NewMetrics() *Metrics {
	return &Metrics{
		detections: make(map[string]uint64),
		suppressed: make(map[string]uint64),
		rules:      make(map[string]uint64),
		blocks:     make(map[string]uint64),
	}
}

func (m *Metrics) add(counts map[string]uint64, label string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	counts[label]++
}

func (m *Metrics) RecordError() { m.errors.Add(1) }

func (g *Guard) recordBlockMetric(reason string) {
	if m := g.cfg.Metrics; m != nil && !g.cfg.DryRun {
		m.add(m.blocks, reason)
	}
}

func (g *Guard) monitorFirewall(ctx context.Context, validate func() error) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := validate()
			wasFailed := g.cfg.Metrics.firewallFailed.Swap(err != nil)
			if err != nil && !wasFailed && g.cfg.OnError != nil {
				g.cfg.OnError(fmt.Errorf("firewall readiness: %w", err))
			}
		}
	}
}
func (m *Metrics) configureDetector(d *analysis.Detector, suppressions *analysis.Suppressions) {
	d.SetSuppressions(suppressions, func(_ *types.LogEntry, det analysis.Detection, _ string, _ analysis.SuppressionRule) {
		m.add(m.suppressed, string(det.Type))
	})
	d.SetRuleMatchObserver(func(id string) { m.add(m.rules, id) })
}

// Handler serves the Prometheus text format and health probes. The supplied
// callbacks report whether Guard has started and whether its sources are open.
func (m *Metrics) Handler(started, sourcesReady func() bool, blocked func() int) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !started() || !sourcesReady() || m.stateFailed.Load() || m.firewallFailed.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprintf(w, "# TYPE caddy_analyzer_requests_total counter\ncaddy_analyzer_requests_total %d\n", m.requests.Load())
		fmt.Fprintf(w, "# TYPE caddy_analyzer_guard_errors_total counter\ncaddy_analyzer_guard_errors_total %d\n", m.errors.Load())
		fmt.Fprintf(w, "# TYPE caddy_analyzer_guard_blocked_ips gauge\ncaddy_analyzer_guard_blocked_ips %d\n", blocked())

		// Copy while locked so a slow scrape cannot stall Guard's hot path.
		m.mu.Lock()
		series := []struct {
			name, label string
			counts      map[string]uint64
		}{
			{"detections_total", "category", maps.Clone(m.detections)},
			{"suppressed_detections_total", "category", maps.Clone(m.suppressed)},
			{"rule_matches_total", "rule", maps.Clone(m.rules)},
			{"guard_blocks_total", "reason", maps.Clone(m.blocks)},
		}
		m.mu.Unlock()
		for _, s := range series {
			fmt.Fprintf(w, "# TYPE caddy_analyzer_%s counter\n", s.name)
			keys := make([]string, 0, len(s.counts))
			for key := range s.counts {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				fmt.Fprintf(w, "caddy_analyzer_%s{%s=\"%s\"} %d\n", s.name, s.label, escapeMetricLabel.Replace(key), s.counts[key])
			}
		}
	})
	return mux
}
