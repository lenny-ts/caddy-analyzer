package rulepack

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
)

func TestVerifyRejectsInvalidSignedPacks(t *testing.T) {
	key, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		change func(*Manifest)
		want   string
	}{
		{"schema", func(m *Manifest) { m.Schema = 2 }, "unsupported rule pack schema"},
		{"name", func(m *Manifest) { m.Name = "../example" }, "valid name"},
		{"short version", func(m *Manifest) { m.Version = "1.0" }, "semantic versions"},
		{"invalid prerequisite", func(m *Manifest) { m.MinAnalyzerVersion = "1.2.3-01" }, "semantic versions"},
		{"duplicate ID", func(m *Manifest) { m.Rules = append(m.Rules, m.Rules[0]) }, "duplicate ID"},
		{"invalid regex", func(m *Manifest) { m.Rules[0].Pattern = "[" }, "invalid regex"},
		{"invalid source", func(m *Manifest) { m.Rules[0].Source = "body" }, "source must be"},
		{"invalid mapping", func(m *Manifest) { m.Rules[0].MITRE = "unknown" }, "invalid MITRE"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			manifest := Manifest{
				Schema: 1, Name: "example", Version: "1.0.0", MinAnalyzerVersion: "1.0.0", Description: "Example",
				Rules: []Rule{{ID: "R-001", DetectionPattern: analysis.DetectionPattern{
					Type: "example", Confidence: 8, Pattern: "^/marker$", Source: "uri", Description: "Example",
				}}},
			}
			tt.change(&manifest)
			raw, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			pack := Envelope{Manifest: raw, Signature: ed25519.Sign(privateKey, raw)}
			if _, err := pack.Verify(key); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("want %q, got %v", tt.want, err)
			}
		})
	}
}

func TestPackSemverPrecedence(t *testing.T) {
	if got := CompareVersions("1.2.3-rc.10", "1.2.3-rc.2"); got != 1 {
		t.Fatalf("numeric prerelease comparison returned %d", got)
	}
	manifest := Manifest{Name: "example", MinAnalyzerVersion: "1.2.3"}
	if err := manifest.CheckCompatibility("1.2.3-dev"); err == nil {
		t.Fatal("prerelease satisfied a final release requirement")
	}
	if err := manifest.CheckCompatibility("v1.2.3+build"); err != nil {
		t.Fatal(err)
	}
}
