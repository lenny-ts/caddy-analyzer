package rulepack

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	MaxInstalled = 32
	// A stored pack wraps the source envelope with its public key and origin.
	maxStoredBytes = maxEnvelopeBytes + 64<<10
)

type Installed struct {
	Source   string            `json:"source"`
	Key      ed25519.PublicKey `json:"public_key"`
	Envelope Envelope          `json:"envelope"`
}

// NormalizeSource accepts a local file or an HTTPS URL. Local paths are made
// absolute so updates do not depend on the caller's working directory.
func NormalizeSource(source string) (string, error) {
	if source == "" {
		return "", fmt.Errorf("rule pack source is empty")
	}
	if strings.Contains(source, "://") {
		u, err := url.Parse(source)
		if err != nil || !validURL(u) {
			return "", fmt.Errorf("rule pack URL must use HTTPS without credentials or a fragment")
		}
		return u.String(), nil
	}
	return filepath.Abs(source)
}

func validURL(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func Fetch(ctx context.Context, source string) (Envelope, error) {
	var envelope Envelope
	var data []byte
	var err error
	if strings.HasPrefix(source, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			return envelope, err
		}
		if !validURL(req.URL) {
			return envelope, fmt.Errorf("invalid rule pack HTTPS URL")
		}
		client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !validURL(req.URL) {
				return fmt.Errorf("invalid rule pack redirect")
			}
			return nil
		}}
		resp, err := client.Do(req)
		if err != nil {
			return envelope, fmt.Errorf("download rule pack: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return envelope, fmt.Errorf("download rule pack: %s", resp.Status)
		}
		data, err = readBounded(resp.Body, maxEnvelopeBytes)
		if err != nil {
			return envelope, err
		}
	} else {
		data, err = readFile(source, maxEnvelopeBytes)
		if err != nil {
			return envelope, err
		}
	}
	if err := decode(data, &envelope); err != nil {
		return envelope, fmt.Errorf("decode rule pack envelope: %w", err)
	}
	return envelope, nil
}

func Names(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".json")
		if !packName.MatchString(name) {
			return nil, fmt.Errorf("invalid installed rule pack filename %q", entry.Name())
		}
		names = append(names, name)
	}
	if len(names) > MaxInstalled {
		return nil, fmt.Errorf("more than %d rule packs installed", MaxInstalled)
	}
	return names, nil
}

func Load(dir, name string) (Installed, Manifest, error) {
	var installed Installed
	var manifest Manifest
	path, err := packPath(dir, name)
	if err != nil {
		return installed, manifest, err
	}
	data, err := readFile(path, maxStoredBytes)
	if err != nil {
		return installed, manifest, err
	}
	if err := decode(data, &installed); err != nil {
		return installed, manifest, fmt.Errorf("decode installed pack %q: %w", name, err)
	}
	manifest, err = installed.Envelope.Verify(installed.Key)
	if err != nil {
		return installed, manifest, fmt.Errorf("verify installed pack %q: %w", name, err)
	}
	if manifest.Name != name {
		return installed, manifest, fmt.Errorf("installed pack %q contains manifest for %q", name, manifest.Name)
	}
	return installed, manifest, nil
}

// Save writes a verified pack using a same-directory atomic replacement.
// Callers serialize read/modify/write operations across processes.
func Save(dir, name string, installed Installed) error {
	path, err := packPath(dir, name)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pack-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	if err := json.NewEncoder(tmp).Encode(installed); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func Remove(dir, name string) error {
	path, err := packPath(dir, name)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

func packPath(dir, name string) (string, error) {
	if !packName.MatchString(name) {
		return "", fmt.Errorf("invalid rule pack name %q", name)
	}
	return filepath.Join(dir, name+".json"), nil
}

func readFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("rule pack file %q is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readBounded(f, limit)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("rule pack exceeds %d bytes", limit)
	}
	return data, nil
}
