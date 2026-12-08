package blocklist

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDefaultFetcher(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/feed":
			if r.Method != http.MethodGet || !strings.HasPrefix(r.Header.Get("User-Agent"), "caddy-analyzer/") ||
				r.Header.Get("Accept") != "text/plain, */*" {
				t.Errorf("unexpected feed request: method=%q headers=%v", r.Method, r.Header)
			}
			_, _ = io.WriteString(w, "192.0.2.42\n")
		case "/truncated":
			w.Header().Set("Content-Length", "50")
			_, _ = io.WriteString(w, "192.0.2.42\n")
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()

	body, err := defaultFetcher(server.URL + "/feed")
	if err != nil || string(body) != "192.0.2.42\n" {
		t.Errorf("successful feed: got body %q, err %v", body, err)
	}
	body, err = defaultFetcher(server.URL + "/unavailable")
	if body != nil || err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Errorf("unavailable feed: got body %q, err %v", body, err)
	}
	body, err = defaultFetcher(server.URL + "/truncated")
	if body != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated feed: got body %q, err %v", body, err)
	}
	body, err = defaultFetcher("://invalid")
	if body != nil || err == nil || !strings.Contains(err.Error(), "build request:") {
		t.Errorf("invalid feed URL: got body %q, err %v", body, err)
	}
	body, err = defaultFetcher("unsupported://example.test/feed")
	if body != nil || err == nil || !strings.Contains(err.Error(), "fetch unsupported://") {
		t.Errorf("unsupported URL scheme: got body %q, err %v", body, err)
	}
}
