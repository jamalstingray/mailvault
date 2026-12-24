package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// Config is the persisted half of the CLI's settings: where the API is and
// the key to reach it with. Everything else is a per-invocation flag.
type Config struct {
	APIURL string `json:"api_url"`
	APIKey string `json:"api_key"`
}

// DefaultConfigPath returns $XDG_CONFIG_HOME/mailvault/config.json, falling
// back to $HOME/.config when XDG_CONFIG_HOME is unset.
func DefaultConfigPath() (string, error) {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "mailvault", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locating your home directory: %w", err)
	}
	return filepath.Join(home, ".config", "mailvault", "config.json"), nil
}

// LoadConfig reads the config at path. A missing file is not an error: it
// yields an empty Config, which flags or environment variables may fill in.
//
// A file readable by anyone but its owner is refused rather than read. It
// holds a usable credential, so a mode that drifted — a careless chmod, a
// restore from a backup, a dotfiles repo — has exposed that credential to
// every other account on the machine, and the whole danger of it is that
// nothing says so.
func LoadConfig(path string) (Config, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("reading config %s: %w", path, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return Config{}, fmt.Errorf(
			"config file %s is readable by other users (mode %04o); it holds your api key, so run: chmod 600 %s",
			path, info.Mode().Perm(), path)
	}

	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is the user's own config, named by them
	if err != nil {
		return Config{}, fmt.Errorf("reading config %s: %w", path, err)
	}

	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("parsing config %s: %w", path, err)
	}
	return c, nil
}

// SaveConfig writes c to path, creating the directory 0700 and the file 0600.
//
// The write is atomic — a temp file in the same directory, then a rename — so
// an interrupted save leaves the previous key intact instead of a truncated
// file that authenticates nothing.
func SaveConfig(path string, c Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating config directory %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(c, "", "  ") //nolint:gosec // G117: intentionally serializing the api key to disk in the config file
	if err != nil {
		return fmt.Errorf("encoding config: %w", err)
	}
	data = append(data, '\n')

	// CreateTemp already uses 0600, but say so explicitly: this file holds a
	// credential for the moment between creation and rename.
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("creating a temporary config file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename succeeds

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("securing the temporary config file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing the temporary config file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("flushing the temporary config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing the temporary config file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing config %s: %w", path, err)
	}
	return nil
}
