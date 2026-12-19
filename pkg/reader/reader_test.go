package reader

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

func readLineTimeout(t *testing.T, ch <-chan string, timeout time.Duration) (string, bool) {
	t.Helper()
	select {
	case line, ok := <-ch:
		return line, ok
	case <-time.After(timeout):
		return "", false
	}
}

func TestFileReaderReadsAllLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	content := "line1\nline2\nline3\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	r := FromSource(types.LogSource{Type: types.SourceFile, Path: path})
	ctx := context.Background()
	lines, err := r.Read(ctx)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	var got []string
	for line := range lines {
		got = append(got, line)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 lines, got %d: %v", len(got), got)
	}
	if got[0] != "line1" || got[2] != "line3" {
		t.Errorf("unexpected lines: %v", got)
	}
}

func TestFileReaderReadsLargeLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	line := strings.Repeat("x", 2*1024*1024)
	if err := os.WriteFile(path, []byte(line+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	lines, err := FromSource(types.LogSource{Type: types.SourceFile, Path: path}).Read(context.Background())
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	got, ok := <-lines
	if !ok {
		t.Fatal("expected large line")
	}
	if got != line {
		t.Fatalf("large line length = %d, want %d", len(got), len(line))
	}
}

func TestFileReaderGlobExpansion(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.log"), []byte("a\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.log"), []byte("b\n"), 0644); err != nil {
		t.Fatal(err)
	}

	pattern := filepath.Join(dir, "*.log")
	r := FromSource(types.LogSource{Type: types.SourceFile, Path: pattern})
	ctx := context.Background()
	lines, err := r.Read(ctx)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	seen := map[string]bool{}
	for line := range lines {
		seen[line] = true
	}
	if !seen["a"] || !seen["b"] {
		t.Errorf("glob expansion did not read both files, got %v", seen)
	}
}

func TestFileReaderFollowAppends(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte("line1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := FromSourceFollow(types.LogSource{Type: types.SourceFile, Path: path})
	lines, err := r.Read(ctx)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	if line, ok := readLineTimeout(t, lines, 2*time.Second); !ok || line != "line1" {
		t.Fatalf("expected initial line1, got %q ok=%v", line, ok)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("line2\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if line, ok := readLineTimeout(t, lines, 2*time.Second); !ok || line != "line2" {
		t.Fatalf("expected appended line2, got %q ok=%v", line, ok)
	}
}

func TestFileReaderFollowRotation(t *testing.T) {
	// Windows cannot rename a file that another handle has open (no
	// FILE_SHARE_DELETE on os.Open), so the rename-while-open rotation
	// pattern used here is Unix-only. The reader still detects truncation
	// (size < pos) and replacement on all platforms.
	if runtime.GOOS == "windows" {
		t.Skip("rename of an open file is not supported on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte("old1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := FromSourceFollow(types.LogSource{Type: types.SourceFile, Path: path})
	lines, err := r.Read(ctx)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	if line, ok := readLineTimeout(t, lines, 2*time.Second); !ok || line != "old1" {
		t.Fatalf("expected old1, got %q ok=%v", line, ok)
	}

	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new1\nnew2\n"), 0644); err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"new1", "new2"} {
		line, ok := readLineTimeout(t, lines, 3*time.Second)
		if !ok || line != want {
			t.Fatalf("expected %s after rotation, got %q ok=%v", want, line, ok)
		}
	}
}

func TestParseSourceSchemes(t *testing.T) {
	tests := []struct {
		raw  string
		want types.LogSource
	}{
		{"-", types.LogSource{Type: types.SourceStdin}},
		{"/var/log/caddy/access.log", types.LogSource{Type: types.SourceFile, Path: "/var/log/caddy/access.log"}},
		{"docker://my-caddy", types.LogSource{Type: types.SourceDocker, Path: "my-caddy"}},
		{"k8s://my-pod", types.LogSource{Type: types.SourceK8s, Path: "my-pod"}},
		{"journalctl://caddy", types.LogSource{Type: types.SourceJournalctl, Path: "caddy"}},
	}
	for _, tt := range tests {
		got := ParseSource(tt.raw)
		if got.Type != tt.want.Type || got.Path != tt.want.Path {
			t.Errorf("ParseSource(%q) = %+v, want %+v", tt.raw, got, tt.want)
		}
	}
}

func TestFileReaderMissingFileReturnsError(t *testing.T) {
	r := FromSource(types.LogSource{Type: types.SourceFile, Path: filepath.Join(t.TempDir(), "no-such-file.log")})
	ctx := context.Background()
	lines, err := r.Read(ctx)
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
	if lines != nil {
		t.Fatalf("expected nil channel on error, got %v", lines)
	}
}

func TestStdinReaderName(t *testing.T) {
	r := &StdinReader{}
	if !strings.Contains(r.Name(), "stdin") {
		t.Errorf("unexpected name %q", r.Name())
	}
}

func TestExecLinesReportsCommandExit(t *testing.T) {
	const childMode = "CADDY_ANALYZER_TEST_READER_CHILD"
	if mode := os.Getenv(childMode); mode != "" {
		_, _ = os.Stdout.WriteString("first record\nlast record")
		if mode == "failure" {
			os.Exit(23)
		}
		os.Exit(0)
	}

	for _, mode := range []string{"success", "failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestExecLinesReportsCommandExit$")
			cmd.Env = append(os.Environ(), childMode+"="+mode)
			var readErr error
			lines, err := execLines(ctx, cmd, newLineChannel(), "test command", &skipCounter{}, &readErr)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for line := range lines {
				got = append(got, line)
			}
			if !slices.Equal(got, []string{"first record", "last record"}) {
				t.Errorf("lines = %q, want both records", got)
			}
			if mode == "success" {
				if readErr != nil {
					t.Errorf("successful command returned %v", readErr)
				}
				return
			}
			var exitErr *exec.ExitError
			if !errors.As(readErr, &exitErr) || exitErr.ExitCode() != 23 {
				t.Errorf("stream error = %v, want exit status 23", readErr)
			}
		})
	}
}
