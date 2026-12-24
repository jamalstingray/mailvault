package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mailvault/mailvault/pkg/mailvault/inboxcrypt"
)

// inboxIdentityEnv holds an inbox's secret key itself, not a path to it, for
// use where there is no key file.
const inboxIdentityEnv = "MAILVAULT_INBOX_IDENTITY"

// validInboxName reports whether name is 1-64 of A-Z a-z 0-9 - _. A name
// becomes a file name, so this is checked before any path is built from one.
func validInboxName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func checkInboxName(name string) error {
	if !validInboxName(name) {
		return usagef("%q is not an inbox name: use 1-64 characters of letters, digits, - and _", name)
	}
	return nil
}

// inboxKeyPath is where the key of the inbox name lives, beside the config
// file. name must have passed validInboxName.
func inboxKeyPath(g *globals, name string) string {
	return filepath.Join(filepath.Dir(g.configPath), "inboxes", name+".key")
}

// ensureInboxKey returns the recipient for name, creating the key file if
// absent and reusing it if present. An existing file is never overwritten: it
// may be the only copy of the key to mail already stored.
func ensureInboxKey(g *globals, name string, now time.Time) (recipient string, created bool, err error) {
	if err := checkInboxName(name); err != nil {
		return "", false, err
	}
	path := inboxKeyPath(g, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, fmt.Errorf("creating the key directory: %w", err)
	}

	identity, recipient, err := inboxcrypt.NewIdentity()
	if err != nil {
		return "", false, err
	}
	err = createKeyFile(path, inboxcrypt.FormatIdentityFile(identity, recipient, now))
	if errors.Is(err, fs.ErrExist) {
		identity, err = readIdentityFile(path)
		if err != nil {
			return "", false, err
		}
		recipient, err = inboxcrypt.Recipient(identity)
		return recipient, false, err
	}
	if err != nil {
		return "", false, fmt.Errorf("writing the key file: %w", err)
	}
	return recipient, true, nil
}

// createKeyFile writes data to a new file at path, failing with fs.ErrExist if
// there is one. It returns only once the data is on disk, and leaves no
// partial file behind.
func createKeyFile(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a validated name in the user's own config directory
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// readIdentityFile returns the identity in the key file at path, refusing one
// that others can read for the reason LoadConfig does. Every failure is a
// configuration error.
func readIdentityFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user's own key file, named by them or by a validated inbox name
	if err != nil {
		return "", configError(fmt.Errorf("reading the key file: %w", err))
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", configError(fmt.Errorf("reading the key file: %w", err))
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", configError(fmt.Errorf(
			"key file %s is readable by other users (mode %04o); it holds a secret key, so run: chmod 600 %s",
			path, info.Mode().Perm(), path))
	}

	data, err := io.ReadAll(f)
	if err != nil {
		return "", configError(fmt.Errorf("reading the key file: %w", err))
	}
	identity, err := inboxcrypt.ParseIdentityFile(data)
	if err != nil {
		return "", configError(fmt.Errorf("key file %s: %w", path, err))
	}
	return identity, nil
}

// loadIdentity applies the lookup order: flagPath, then
// MAILVAULT_INBOX_IDENTITY, then the key file for name. A source that is given
// but unusable is an error, never skipped. No error quotes a key.
func loadIdentity(g *globals, flagPath, name string) (identity string, err error) {
	if flagPath != "" {
		return readIdentityFile(flagPath)
	}
	if v := strings.TrimSpace(os.Getenv(inboxIdentityEnv)); v != "" {
		if _, err := inboxcrypt.Recipient(v); err != nil {
			return "", configError(fmt.Errorf("%s: %w", inboxIdentityEnv, err))
		}
		return v, nil
	}

	if err := checkInboxName(name); err != nil {
		return "", err
	}
	path := inboxKeyPath(g, name)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return "", usagef("no key for inbox %s: pass --identity <file>, set %s, or put the key at %s",
			name, inboxIdentityEnv, path)
	}
	return readIdentityFile(path)
}
