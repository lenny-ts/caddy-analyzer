package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/lenny-ts/caddy-analyzer/pkg/config"
	"github.com/lenny-ts/caddy-analyzer/pkg/rulepack"
	"github.com/spf13/cobra"
)

var rulePackDir string

func init() {
	rootCmd.PersistentFlags().StringVar(&rulePackDir, "rule-pack-dir", "", "Installed rule packs directory (defaults to rules/ next to the global config)")
}

func installedRulePackDir() (string, error) {
	if rulePackDir != "" {
		return rulePackDir, nil
	}
	path, err := config.DefaultConfigPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(path), "rules"), nil
}

func loadInstalledPatterns() error {
	dir, err := installedRulePackDir()
	if err != nil {
		// An unset home directory only matters if a pack directory is selected.
		return nil
	}
	names, err := rulepack.Names(dir)
	if err != nil {
		return fmt.Errorf("list rule packs: %w", err)
	}
	for _, name := range names {
		_, manifest, err := rulepack.Load(dir, name)
		if err != nil {
			return err
		}
		if err := manifest.CheckCompatibility(Version); err != nil {
			return err
		}
		customPatterns = append(customPatterns, manifest.Patterns()...)
	}
	return nil
}

func newRulePackCommands() []*cobra.Command {
	var keyPath string
	install := &cobra.Command{
		Use:   "install <file-or-https-url>",
		Short: "Install a signed rule pack using a trusted Ed25519 public key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return installRulePack(cmd, args[0], keyPath)
		},
	}
	install.Flags().StringVar(&keyPath, "public-key", "", "Trusted Ed25519 public key (PEM file)")
	_ = install.MarkFlagRequired("public-key")
	commands := []*cobra.Command{
		install,
		{
			Use:   "list",
			Short: "List installed rule packs",
			Args:  cobra.NoArgs,
			RunE:  func(cmd *cobra.Command, _ []string) error { return listRulePacks(cmd, "") },
		},
		{
			Use:   "search <term>",
			Short: "Search the names and descriptions of installed rule packs",
			Args:  cobra.ExactArgs(1),
			RunE:  func(cmd *cobra.Command, args []string) error { return listRulePacks(cmd, args[0]) },
		},
		{
			Use:   "update [name]",
			Short: "Update installed rule packs from their original sources and pinned keys",
			Args:  cobra.MaximumNArgs(1),
			RunE:  updateRulePacks,
		},
		{
			Use:   "remove <name>",
			Short: "Remove an installed rule pack",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return withRulePackLock(func(dir string) error {
					if err := rulepack.Remove(dir, args[0]); err != nil {
						return fmt.Errorf("remove pack %q: %w", args[0], err)
					}
					fmt.Fprintf(cmd.OutOrStdout(), "Removed %s\n", args[0])
					return nil
				})
			},
		},
	}
	for _, cmd := range commands {
		cmd.Annotations = map[string]string{"rule-pack-management": "true"}
	}
	return commands
}

func installRulePack(cmd *cobra.Command, rawSource, keyPath string) error {
	source, err := rulepack.NormalizeSource(rawSource)
	if err != nil {
		return err
	}
	key, err := rulepack.LoadPublicKey(keyPath)
	if err != nil {
		return err
	}
	envelope, err := rulepack.Fetch(cmd.Context(), source)
	if err != nil {
		return err
	}
	manifest, err := envelope.Verify(key)
	if err != nil {
		return err
	}
	if err := manifest.CheckCompatibility(Version); err != nil {
		return err
	}
	err = withRulePackLock(func(dir string) error {
		names, err := rulepack.Names(dir)
		if err != nil {
			return err
		}
		if slices.Contains(names, manifest.Name) {
			return fmt.Errorf("pack %q is already installed; use rules update", manifest.Name)
		}
		if len(names) >= rulepack.MaxInstalled {
			return fmt.Errorf("cannot install more than %d rule packs", rulepack.MaxInstalled)
		}
		return rulepack.Save(dir, manifest.Name, rulepack.Installed{Source: source, Key: key, Envelope: envelope})
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Installed %s %s\n", manifest.Name, manifest.Version)
	return nil
}

func listRulePacks(cmd *cobra.Command, search string) error {
	dir, err := installedRulePackDir()
	if err != nil {
		return err
	}
	names, err := rulepack.Names(dir)
	if err != nil {
		return err
	}
	found := false
	for _, name := range names {
		_, manifest, err := rulepack.Load(dir, name)
		if err != nil {
			return err
		}
		if !strings.Contains(strings.ToLower(name+" "+manifest.Description), strings.ToLower(search)) {
			continue
		}
		found = true
		fmt.Fprintf(cmd.OutOrStdout(), "%s %s — %q (%d rules)\n", name, manifest.Version, manifest.Description, len(manifest.Rules))
	}
	if !found {
		fmt.Fprintln(cmd.OutOrStdout(), "No matching installed rule packs.")
	}
	return nil
}

func updateRulePacks(cmd *cobra.Command, args []string) error {
	dir, err := installedRulePackDir()
	if err != nil {
		return err
	}
	names := args
	if len(names) == 0 {
		names, err = rulepack.Names(dir)
		if err != nil {
			return err
		}
	}
	var updateErrs []error
	for _, name := range names {
		if err := updateRulePack(cmd, dir, name); err != nil {
			updateErrs = append(updateErrs, fmt.Errorf("update %s: %w", name, err))
		}
	}
	return errors.Join(updateErrs...)
}

func updateRulePack(cmd *cobra.Command, dir, name string) error {
	current, _, err := rulepack.Load(dir, name)
	if err != nil {
		return err
	}
	source, err := rulepack.NormalizeSource(current.Source)
	if err != nil {
		return err
	}
	envelope, err := rulepack.Fetch(cmd.Context(), source)
	if err != nil {
		return err
	}
	manifest, err := envelope.Verify(current.Key)
	if err != nil {
		return err
	}
	if manifest.Name != name {
		return fmt.Errorf("source supplied pack %q", manifest.Name)
	}
	if err := manifest.CheckCompatibility(Version); err != nil {
		return err
	}
	return withRulePackLock(func(dir string) error {
		latest, previous, err := rulepack.Load(dir, name)
		if err != nil {
			return err
		}
		if latest.Source != current.Source || !bytes.Equal(latest.Key, current.Key) {
			return fmt.Errorf("pack source or key changed during update; retry")
		}
		switch rulepack.CompareVersions(manifest.Version, previous.Version) {
		case -1:
			return fmt.Errorf("refusing downgrade from %s to %s", previous.Version, manifest.Version)
		case 0:
			if !bytes.Equal(latest.Envelope.Manifest, envelope.Manifest) {
				return fmt.Errorf("manifest changed without a version bump (%s)", previous.Version)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s %s is already up to date\n", name, previous.Version)
			return nil
		}
		latest.Envelope = envelope
		if err := rulepack.Save(dir, name, latest); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Updated %s from %s to %s\n", name, previous.Version, manifest.Version)
		return nil
	})
}

func withRulePackLock(fn func(dir string) error) error {
	dir, err := installedRulePackDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := lockFileExclusive(lock); err != nil {
		return fmt.Errorf("lock rule pack store: %w", err)
	}
	return fn(dir)
}
