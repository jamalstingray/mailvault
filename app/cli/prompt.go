package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// isTerminal reports whether r is an interactive terminal. Tests wire a
// bytes reader in, which is never one, so they take the non-interactive path
// without any special casing.
func isTerminal(r io.Reader) (*os.File, bool) {
	f, ok := r.(*os.File)
	if !ok {
		return nil, false
	}
	return f, term.IsTerminal(int(f.Fd())) //nolint:gosec // G115: a file descriptor is always small enough for int
}

// readSecret reads a credential without echoing it when it can, and reads one
// line otherwise so `echo "$KEY" | mailvault login` works. The prompt goes to
// stderr, keeping stdout free for the command's own output.
func (g *globals) readSecret(prompt string) (string, error) {
	if f, ok := isTerminal(g.stdin); ok {
		_, _ = fmt.Fprint(g.stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // G115: a file descriptor is always small enough for int
		_, _ = fmt.Fprintln(g.stderr)
		if err != nil {
			return "", fmt.Errorf("reading the key: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}

	line, err := bufio.NewReader(g.stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading the key: %w", err)
	}
	return strings.TrimSpace(line), nil
}

// confirm asks before something irreversible. force skips the question, and
// is required when there is no terminal to ask on: a script must state its
// intent rather than have a prompt silently answered for it.
func (g *globals) confirm(action string, force bool) error {
	if force {
		return nil
	}
	if _, ok := isTerminal(g.stdin); !ok {
		return usagef("refusing to %s without a terminal to confirm on: pass --force", action)
	}

	_, _ = fmt.Fprintf(g.stderr, "%s? [y/N]: ", action)
	line, err := bufio.NewReader(g.stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("reading your answer: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(line), "y") {
		return &codedError{code: exitUsage, kind: "usage", err: errors.New("cancelled")}
	}
	return nil
}
