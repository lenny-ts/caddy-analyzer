package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestTailPathStyleUsesTerminalForeground(t *testing.T) {
	if !styleTailPath.GetBold() {
		t.Fatal("path must be bold")
	}
	if _, ok := styleTailPath.GetForeground().(lipgloss.NoColor); !ok {
		t.Fatalf("path foreground = %v, want terminal default", styleTailPath.GetForeground())
	}
}

func TestTailShowHost(t *testing.T) {
	isolateCommandConfig(t)
	log := filepath.Join(t.TempDir(), "mixed.log")
	const content = `{"msg":"handled request","request":{"method":"GET","uri":"/first","host":"first.example.test:8443"},"status":200}
{"msg":"handled request","request":{"method":"GET","uri":"/second","host":"second.example.test"},"status":200}
{"msg":"handled request","request":{"method":"GET","uri":"/no-host"},"status":200}
{"level":"warn","logger":"tls","msg":"operational event"}
{"msg":"handled request","request":{"method":"GET","uri":"/escaped","host":"example\u001b.test\n"},"status":200}
`
	if err := os.WriteFile(log, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		args []string
		want []string
	}{
		{"default", nil, nil},
		{"with detection", []string{"--show-host", "--detect"}, []string{
			`/first  host="first.example.test:8443"`, `/second  host="second.example.test"`, `/escaped  host="example\x1b.test\n"`,
		}},
		{"defanged", []string{"--show-host", "--defang"}, []string{
			`/first  host="first[.]example[.]test:8443"`, `/second  host="second[.]example[.]test"`, `/escaped  host="example\x1b[.]test\n"`,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useCommandStdin(t, log)
			got := captureReportOutput(t, &os.Stdout, func() {
				if err := executeReportCommand(t, append([]string{"tail", "-"}, tt.args...)...); err != nil {
					t.Fatal(err)
				}
			})
			if n := strings.Count(got, "host="); n != len(tt.want) {
				t.Fatalf("got %d host labels, want %d: %s", n, len(tt.want), got)
			}
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q in %s", want, got)
				}
			}
		})
	}
}

func TestTailFormat(t *testing.T) {
	isolateCommandConfig(t)
	log := filepath.Join(t.TempDir(), "mixed.log")
	const content = `{"ts":1700000000,"msg":"handled request","request":{"method":"GET","uri":"/first","host":"example.test","remote_ip":"192.0.2.1"},"status":200,"size":123,"duration":0.5}
{"ts":1700000001,"level":"warn","logger":"tls","msg":"operational event"}
`
	if err := os.WriteFile(log, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		args []string
		want []string
	}{
		{"csv", []string{"-f", "csv", "tail", "-"}, []string{
			"timestamp,type,method,path,host,status,size,duration,remote_ip,level,logger,message,detections",
			",access,GET,/first,example.test,200,123,0.5,192.0.2.1,,,,",
			",operational,,,,,,,,warn,tls,operational event,",
		}},
		{"json", []string{"--format", "json", "tail", "-"}, []string{
			`"type":"access"`, `"method":"GET"`, `"path":"/first"`, `"status":200`,
			`"type":"operational"`, `"level":"warn"`, `"message":"operational event"`,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useCommandStdin(t, log)
			got := captureReportOutput(t, &os.Stdout, func() {
				if err := executeReportCommand(t, tt.args...); err != nil {
					t.Fatal(err)
				}
			})
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q in %s", want, got)
				}
			}
		})
	}

	t.Run("unsupported format is an error, not silently ignored", func(t *testing.T) {
		useCommandStdin(t, log)
		err := executeReportCommand(t, "--format", "html", "tail", "-")
		if err == nil || !strings.Contains(err.Error(), "unsupported --format") {
			t.Fatalf("err = %v, want unsupported --format error", err)
		}
	})

	t.Run("write error fails the command", func(t *testing.T) {
		useCommandStdin(t, log)
		closed, err := os.CreateTemp(t.TempDir(), "stdout")
		if err != nil {
			t.Fatal(err)
		}
		if err := closed.Close(); err != nil {
			t.Fatal(err)
		}
		stdout := os.Stdout
		os.Stdout = closed
		t.Cleanup(func() { os.Stdout = stdout })

		err = executeReportCommand(t, "tail", "-", "--format", "json")
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("err = %v, want closed stdout error", err)
		}
	})
}
