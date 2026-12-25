package cmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
	"github.com/lenny-ts/caddy-analyzer/pkg/rulepack"
	"github.com/spf13/cobra"
)

func TestSignedRulePackLifecycle(t *testing.T) {
	priorPatterns := customPatterns
	t.Cleanup(func() { customPatterns = priorPatterns })
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	sourceDir := t.TempDir()
	keyPath := filepath.Join(sourceDir, "publisher.pem")
	packPath := filepath.Join(sourceDir, "example.json")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: keyDER}))
	makePack := func(version, minVersion, pattern string, tamper bool) {
		t.Helper()
		manifest := rulepack.Manifest{
			Schema: 1, Name: "example", Version: version, MinAnalyzerVersion: minVersion, Description: "Example monitoring",
			Rules: []rulepack.Rule{{
				ID: "PROBE-001", DetectionPattern: analysis.DetectionPattern{
					Type: "example_probe", Pattern: pattern, Description: "Example probe", Confidence: 8, Source: "uri",
				},
			}},
		}
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		signature := ed25519.Sign(privateKey, raw)
		if tamper {
			signature[0] ^= 1
		}
		data, err := json.Marshal(rulepack.Envelope{Manifest: raw, Signature: signature})
		if err != nil {
			t.Fatal(err)
		}
		write(packPath, data)
	}
	run := func(want string, ok bool, args ...string) {
		t.Helper()
		rules := &cobra.Command{Use: "rules", SilenceErrors: true, SilenceUsage: true}
		rules.AddCommand(newRulePackCommands()...)
		var output bytes.Buffer
		rules.SetOut(&output)
		rules.SetArgs(args)
		err := rules.Execute()
		if ok {
			if err != nil || !strings.Contains(output.String(), want) {
				t.Fatalf("%v: want %q; got %v\n%s", args, want, err, output.String())
			}
		} else if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: want error containing %q, got %v", args, want, err)
		}
	}

	makePack("1.0.0", "999.0.0", "^/first-marker$", false)
	run("requires caddy-analyzer", false, "install", packPath, "--public-key", keyPath)
	makePack("1.0.0", "0.1.0", "^/first-marker$", true)
	run("invalid rule pack signature", false, "install", packPath, "--public-key", keyPath)
	makePack("1.0.0", "0.1.0", "^/first-marker$", false)
	run("Installed example 1.0.0", true, "install", packPath, "--public-key", keyPath)
	run("already installed", false, "install", packPath, "--public-key", keyPath)
	run("example 1.0.0", true, "list")
	run("example 1.0.0", true, "search", "MONITORING")
	run("No matching installed", true, "search", "missing")

	makePack("1.1.0", "0.1.0", "^/second-marker$", true)
	run("invalid rule pack signature", false, "update", "example")
	run("example 1.0.0", true, "list")
	makePack("1.1.0", "0.1.0", "^/second-marker$", false)
	run("Updated example from 1.0.0 to 1.1.0", true, "update")
	run("already up to date", true, "update", "example")
	makePack("1.0.0", "0.1.0", "^/first-marker$", false)
	run("refusing downgrade", false, "update", "example")
	makePack("1.1.0", "0.1.0", "^/changed-without-a-version$", false)
	run("without a version bump", false, "update", "example")

	customPatterns = nil
	if err := loadInstalledPatterns(); err != nil {
		t.Fatal(err)
	}
	if len(customPatterns) != 1 || customPatterns[0].ID != "EXAMPLE:PROBE-001" {
		t.Fatalf("pack signatures not loaded: %+v", customPatterns)
	}
	explain := newRulesTestCmd()
	var output bytes.Buffer
	explain.SetOut(&output)
	explain.SetArgs([]string{"/second-marker"})
	if err := explain.Execute(); err != nil || !strings.Contains(output.String(), "Rule: EXAMPLE:PROBE-001") {
		t.Fatalf("expected installed signature to match: %v\n%s", err, output.String())
	}
	run("invalid rule pack name", false, "remove", "../example")
	run("Removed example", true, "remove", "example")
	run("No matching installed", true, "list")
}
