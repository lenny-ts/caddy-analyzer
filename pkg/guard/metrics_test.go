package guard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
)

func TestGuardMetricsFollowDetectionsAndBans(t *testing.T) {
	patterns := []analysis.DetectionPattern{
		{ID: "EXAMPLE:PRIMARY", Type: "example_probe", Pattern: "example-signal", Description: "primary", Confidence: 7, Source: "uri"},
		{ID: "EXAMPLE:SECONDARY", Type: "example_probe", Pattern: "example-signal", Description: "secondary", Confidence: 6, Source: "uri"},
		{ID: "EXAMPLE:EXCEPTION", Type: "example_probe", Pattern: "example-signal", Description: "suppressed", Confidence: 9, Source: "uri"},
	}
	suppressions, err := analysis.CompileSuppressions([]analysis.SuppressionRule{{Rule: "EXAMPLE:EXCEPTION", Global: true}}, patterns)
	if err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics()
	g := New(Config{
		Metrics: metrics, CustomPatterns: patterns, Suppressions: suppressions,
		Window: time.Minute, Blocker: newFakeBlocker(), DetectionConfidence: 7,
	})
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		g.Evaluate(caddyLine(ip, "/example-signal", "GET", 200))
		if got := g.Tick(context.Background()); len(got) != 1 || got[0].IP != ip {
			t.Fatalf("expected ban of %s, got %+v", ip, got)
		}
		now := time.Now()
		g.resetWindow(now, time.Minute)
	}
	handler := metrics.Handler(func() bool { return true }, func() bool { return true }, g.Count)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if resp.Code != http.StatusOK || resp.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("invalid Prometheus response: %s (%d)", resp.Header(), resp.Code)
	}
	body := resp.Body.String()
	for _, line := range []string{
		`caddy_analyzer_requests_total 2`,
		`caddy_analyzer_guard_blocked_ips 2`,
		`caddy_analyzer_guard_blocks_total{reason="detection"} 2`,
		`caddy_analyzer_detections_total{category="example_probe"} 2`,
		`caddy_analyzer_suppressed_detections_total{category="example_probe"} 2`,
		`caddy_analyzer_rule_matches_total{rule="EXAMPLE:PRIMARY"} 2`,
		`caddy_analyzer_rule_matches_total{rule="EXAMPLE:SECONDARY"} 2`,
	} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, body)
		}
	}
	for _, sensitive := range []string{"EXAMPLE:EXCEPTION", "192.0.2.", "example-signal"} {
		if strings.Contains(body, sensitive) {
			t.Errorf("unexpected label %q in:\n%s", sensitive, body)
		}
	}
}

func TestGuardHealthAndReadiness(t *testing.T) {
	metrics := NewMetrics()
	started, sourcesReady := false, true
	handler := metrics.Handler(func() bool { return started }, func() bool { return sourcesReady }, func() int { return 0 })
	check := func(endpoint string, want int) {
		t.Helper()
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, endpoint, nil))
		if resp.Code != want {
			t.Errorf("%s returned %d, want %d", endpoint, resp.Code, want)
		}
	}
	check("/healthz", http.StatusOK)
	check("/readyz", http.StatusServiceUnavailable)
	started = true
	check("/readyz", http.StatusOK)
	sourcesReady = false
	check("/readyz", http.StatusServiceUnavailable)
	sourcesReady = true
	metrics.firewallFailed.Store(true)
	check("/readyz", http.StatusServiceUnavailable)
	metrics.firewallFailed.Store(false)
	metrics.stateFailed.Store(true)
	check("/readyz", http.StatusServiceUnavailable)
	metrics.stateFailed.Store(false)
	check("/readyz", http.StatusOK)
	check("/unknown", http.StatusNotFound)
}
