// Package rulepack verifies and loads independently distributed detection rules.
package rulepack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
	"golang.org/x/mod/semver"
)

const (
	maxEnvelopeBytes = 2 << 20
	maxRules         = 256
)

var (
	packName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	ruleID   = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{0,62}$`)
	mitreID  = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

type Manifest struct {
	Schema             int               `json:"schema"`
	Name               string            `json:"name"`
	Version            string            `json:"version"`
	Description        string            `json:"description"`
	MinAnalyzerVersion string            `json:"min_analyzer_version"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	Rules              []Rule            `json:"rules"`
}

type Rule struct {
	ID string `json:"id"`
	analysis.DetectionPattern
}

// Envelope signs the exact decoded manifest bytes. Both fields are base64 in
// JSON so transport and pretty-printing cannot change what was signed.
type Envelope struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}

func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := readFile(path, 8<<10)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("expected a PEM Ed25519 public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	publicKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected an Ed25519 public key")
	}
	return publicKey, nil
}

func (e Envelope) Verify(key ed25519.PublicKey) (Manifest, error) {
	var manifest Manifest
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, e.Manifest, e.Signature) {
		return manifest, fmt.Errorf("invalid rule pack signature")
	}
	if err := decode(e.Manifest, &manifest); err != nil {
		return manifest, fmt.Errorf("invalid rule pack manifest: %w", err)
	}
	if manifest.Schema != 1 {
		return manifest, fmt.Errorf("unsupported rule pack schema %d", manifest.Schema)
	}
	if !packName.MatchString(manifest.Name) || strings.TrimSpace(manifest.Description) == "" {
		return manifest, fmt.Errorf("rule pack requires a valid name and description")
	}
	if !validVersion(manifest.Version) || !validVersion(manifest.MinAnalyzerVersion) {
		return manifest, fmt.Errorf("rule pack version and minimum analyzer version must be semantic versions")
	}
	if len(manifest.Rules) == 0 || len(manifest.Rules) > maxRules {
		return manifest, fmt.Errorf("rule pack must contain between 1 and %d rules", maxRules)
	}
	seen := make(map[string]bool, len(manifest.Rules))
	patterns := manifest.Patterns()
	for i, rule := range manifest.Rules {
		if !ruleID.MatchString(rule.ID) || seen[rule.ID] {
			return manifest, fmt.Errorf("rule %d: invalid or duplicate ID %q", i+1, rule.ID)
		}
		seen[rule.ID] = true
		if rule.MITRE != "" {
			for id := range strings.SplitSeq(rule.MITRE, ",") {
				if !mitreID.MatchString(strings.TrimSpace(id)) {
					return manifest, fmt.Errorf("rule %q: invalid MITRE ATT&CK ID %q", rule.ID, id)
				}
			}
		}
	}
	if err := analysis.ValidatePatterns(patterns); err != nil {
		return manifest, err
	}
	for i := range patterns {
		manifest.Rules[i].DetectionPattern = patterns[i]
	}
	return manifest, nil
}

func (m Manifest) Patterns() []analysis.DetectionPattern {
	out := make([]analysis.DetectionPattern, 0, len(m.Rules))
	for _, rule := range m.Rules {
		pattern := rule.DetectionPattern
		pattern.ID = strings.ToUpper(m.Name) + ":" + rule.ID
		out = append(out, pattern)
	}
	return out
}

func (m Manifest) CheckCompatibility(version string) error {
	if !validVersion(version) || CompareVersions(version, m.MinAnalyzerVersion) < 0 {
		return fmt.Errorf("pack %q requires caddy-analyzer %s or newer (running %s)", m.Name, m.MinAnalyzerVersion, version)
	}
	return nil
}

func CompareVersions(a, b string) int {
	return semver.Compare(withVersionPrefix(a), withVersionPrefix(b))
}

func withVersionPrefix(v string) string { return "v" + strings.TrimPrefix(v, "v") }

func validVersion(v string) bool {
	v = withVersionPrefix(v)
	core := v
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		core = v[:i]
	}
	return strings.Count(core, ".") == 2 && semver.IsValid(v)
}

func decode(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected data after JSON object")
	}
	return nil
}
