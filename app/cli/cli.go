// Package cli is the mailvault command-line client.
//
// Every command reaches the system through pkg/mailvault, the REST client:
// nothing here imports domain or gateway packages. The API is the boundary,
// and a second path into the domain would be a second set of rules to keep in
// step with the server's.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/spf13/cobra"
)

// Exit codes. They are a documented interface: scripts branch on them, so a
// command must use one of these rather than inventing its own.
const (
	exitOK           = 0 // success
	exitFailure      = 1 // unexpected: anything unmapped
	exitUsage        = 2 // bad flags, bad arguments, or unusable configuration
	exitUnauthorized = 3 // the credential was missing or refused
	exitNotFound     = 4 // no such domain, address or key
	exitConflict     = 5 // it already exists, or it changed while the command ran
	exitValidation   = 6 // the server rejected the input
	exitUnavailable  = 7 // network failure, server error, DNS outage: retryable
	exitUnverified   = 8 // the domain's TXT record was not found
	exitNoMail       = 9 // nothing arrived before --wait passed
	// exitEndpointUnverified is not exitUnverified: that one is DNS that may
	// not have propagated yet, this one is the caller's own HTTP endpoint
	// not answering its challenge.
	exitEndpointUnverified = 10 // the endpoint did not complete its verification handshake
	// exitContested is not exitConflict: a conflict on `domain verify` is
	// final while the other account's record stands, and this is a wait
	// with a date on it.
	exitContested = 11 // the domain's record was found, but who holds the domain is not settled yet
)

// codedError is an error whose exit code the CLI chose, rather than one
// derived from an API response. kind is the machine-readable code used in
// --output json mode.
type codedError struct {
	code int
	kind string
	err  error
}

func (e *codedError) Error() string { return e.err.Error() }
func (e *codedError) Unwrap() error { return e.err }

// usagef reports a command the CLI rejected before sending anything.
func usagef(format string, a ...any) error {
	return &codedError{code: exitUsage, kind: "usage", err: fmt.Errorf(format, a...)}
}

// configError reports an unusable configuration file. It shares usage's exit
// code because in both cases the command was rejected locally and no request
// was made, but keeps its own kind so a JSON consumer can tell them apart.
func configError(err error) error {
	return &codedError{code: exitUsage, kind: "config", err: err}
}

// globals holds the settings every command shares, resolved once before any
// command runs.
type globals struct {
	apiURL     string
	apiKey     string
	configPath string
	output     string
	timeout    time.Duration
	insecure   bool

	// fileConfig is what the config file held, so login and logout can write
	// back without re-reading it.
	fileConfig Config

	// flagChanged reports whether a global flag was explicitly set on the
	// command line. It is a closure over the root flag set rather than a
	// pflag.FlagSet field, so this package needs no direct pflag import.
	flagChanged func(name string) bool

	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

// resolve applies the precedence rule — flag, then environment, then config
// file — and validates what came out. Flags default to the empty string so an
// unset flag is distinguishable from one set to its default value; if cobra
// carried the defaults, the environment could never win.
//
// loadConfig says whether the config file is read at all. A command that
// touches no configuration — version — passes false, so a config file with a
// drifted mode cannot take down the one command worth running on a broken
// install.
func (g *globals) resolve(loadConfig bool) error {
	// The output mode is settled first so that every failure below is
	// rendered in the mode the caller asked for, including one raised by the
	// config file itself.
	if g.output == "" {
		g.output = os.Getenv("MAILVAULT_OUTPUT")
	}
	if g.output == "" {
		g.output = "text"
	}
	if g.output != "text" && g.output != "json" {
		return usagef("--output must be text or json, got %q", g.output)
	}

	var fileCfg Config
	if loadConfig {
		if g.configPath == "" {
			if v := os.Getenv("MAILVAULT_CONFIG"); v != "" {
				g.configPath = v
			} else {
				p, err := DefaultConfigPath()
				if err != nil {
					return configError(err)
				}
				g.configPath = p
			}
		}

		var err error
		fileCfg, err = LoadConfig(g.configPath)
		if err != nil {
			return configError(err)
		}
		g.fileConfig = fileCfg
	}

	if g.apiURL == "" {
		g.apiURL = os.Getenv("MAILVAULT_API_URL")
	}
	if g.apiURL == "" {
		g.apiURL = fileCfg.APIURL
	}
	if g.apiKey == "" {
		g.apiKey = os.Getenv("MAILVAULT_API_KEY")
	}
	if g.apiKey == "" {
		g.apiKey = fileCfg.APIKey
	}

	// --insecure is the one boolean among the environment settings, so its
	// value is parsed rather than merely tested for presence: MAILVAULT_INSECURE=false
	// must not switch plaintext transport on. An explicitly-set flag always wins.
	if g.flagChanged == nil || !g.flagChanged("insecure") {
		if v, err := strconv.ParseBool(os.Getenv("MAILVAULT_INSECURE")); err == nil {
			g.insecure = v
		}
	}
	return nil
}

// usageArgs adapts a cobra positional-argument validator so a violation
// exits 2, the documented code for a command rejected before anything was
// sent, rather than falling through to 1.
func usageArgs(v cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := v(cmd, args); err != nil {
			return usagef("%s", err.Error())
		}
		return nil
	}
}

// groupArgs and groupRunE give a command group the same unknown-subcommand
// handling the root has: no arguments shows help, anything else is a usage
// error rather than a silent success. Without them cobra prints help and
// returns nil, so a typo exits 0 and, in --output json mode, writes help text
// to the stdout that must carry exactly one JSON value.
var groupArgs = cobra.ArbitraryArgs

func groupRunE(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return cmd.Help()
	}
	return usagef("unknown command %q for %q", args[0], cmd.CommandPath())
}

func (g *globals) printer() *printer {
	return &printer{out: g.stdout, err: g.stderr, json: g.output == "json"}
}

// client builds the API client for this invocation.
func (g *globals) client() (*mailvault.Client, error) {
	if g.apiURL == "" {
		return nil, usagef("no api url configured: pass --api-url, set MAILVAULT_API_URL, or run: mailvault login --api-url https://mail.example.com")
	}

	opts := []mailvault.Option{
		mailvault.WithUserAgent("mailvault-cli/" + version),
		mailvault.WithHTTPClient(&http.Client{Timeout: g.timeout}),
	}
	if g.apiKey != "" {
		opts = append(opts, mailvault.WithAPIKey(g.apiKey))
	}
	if g.insecure {
		opts = append(opts, mailvault.WithInsecureHTTP())
	}

	c, err := mailvault.New(g.apiURL, opts...)
	if errors.Is(err, mailvault.ErrPlainHTTP) {
		// The client library names its own option; whoever is at the
		// command line has a flag instead.
		host := g.apiURL
		if u, perr := url.Parse(g.apiURL); perr == nil && u.Host != "" {
			host = u.Host
		}
		return nil, usagef("refusing to send an api key over plain http to %q: use https, or pass --insecure if the connection is already protected", host)
	}
	if err != nil {
		// A bad base URL is the operator's input, not a server failure.
		return nil, &codedError{code: exitUsage, kind: "usage", err: err}
	}
	return c, nil
}

// newRootCmd builds the command tree.
func newRootCmd(g *globals) *cobra.Command {
	root := &cobra.Command{
		Use:   "mailvault",
		Short: "Manage MailVault domains, forwarding addresses, encrypted inboxes and API keys",
		Long: "mailvault is the command-line client for a MailVault server: domains, forwarding\n" +
			"addresses, encrypted inboxes and API keys.\n\n" +
			"Start with:  mailvault login --api-url https://mail.example.com",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          groupArgs,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			return g.resolve(true)
		},
		// Reached only when no subcommand matched: with no arguments show
		// help, otherwise report the unknown command as a usage error.
		RunE: groupRunE,
	}

	f := root.PersistentFlags()
	f.StringVar(&g.apiURL, "api-url", "", "base URL of the MailVault API (env MAILVAULT_API_URL)")
	f.StringVar(&g.apiKey, "api-key", "", "API key to authenticate with (env MAILVAULT_API_KEY)")
	f.StringVar(&g.configPath, "config", "", "path to the config file (env MAILVAULT_CONFIG)")
	f.StringVar(&g.output, "output", "", "output format: text or json (env MAILVAULT_OUTPUT)")
	f.DurationVar(&g.timeout, "timeout", 30*time.Second, "timeout for each API request")
	f.BoolVar(&g.insecure, "insecure", false, "allow plain http to a remote host (env MAILVAULT_INSECURE)")

	// Captured as a closure so resolve can tell an explicitly-set flag from
	// an unset one without this package importing pflag.
	g.flagChanged = f.Changed

	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &codedError{code: exitUsage, kind: "usage", err: err}
	})

	root.AddCommand(
		newRegisterCmd(g),
		newLoginCmd(g),
		newLogoutCmd(g),
		newWhoamiCmd(g),
		newKeysCmd(g),
		newDomainCmd(g),
		newAddrCmd(g),
		newEndpointCmd(g),
		newInboxCmd(g),
		newVersionCmd(g),
	)
	return root
}

// Execute runs the CLI and returns the process exit code.
func Execute(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	g := &globals{stdin: stdin, stdout: stdout, stderr: stderr}

	root := newRootCmd(g)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.Execute()
	if err == nil {
		return exitOK
	}

	code := exitCodeFor(err)
	if g.output == "json" {
		// Written here rather than through printer: this must reach stderr
		// even when the failure happened before a printer existed.
		writeErrorJSON(stderr, errorCodeFor(err), errorMessageFor(err))
	} else {
		_, _ = fmt.Fprintf(stderr, "Error: %s\n", safeText(errorMessageFor(err)))
	}
	return code
}

// writeErrorJSON writes the documented error envelope,
// {"error":"<code>","message":"<message>"}, as one line. It goes through
// encoding/json because the message is whatever a server or the caller's own
// argument put in it: Go's %q writes Go escapes, and \x1b, \x00 and \a are
// not JSON, so a caller parsing stderr would get a syntax error in place of
// the error.
//
// Valid JSON is not yet safe to print. encoding/json escapes the controls
// below U+0020 and nothing else, which leaves DEL, the C1 controls (U+009B
// opens a control sequence by itself) and the bidirectional overrides as
// they are; stderr is usually a terminal. escapeUnprintable finishes the
// job, as safeText does for text output.
func writeErrorJSON(w io.Writer, code, message string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// The default turns <, > and & into \u escapes for the benefit of HTML,
	// which stderr is not.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{code, message}); err != nil {
		// Two strings cannot fail to encode; if they ever do, say so in the
		// same shape rather than print nothing.
		buf.Reset()
		buf.WriteString(`{"error":"internal","message":"the error could not be encoded"}` + "\n")
	}
	line := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	_, _ = w.Write(append(escapeUnprintable(line), '\n'))
}

// escapeUnprintable rewrites encoded JSON so that every rune that is not
// printable becomes a \uXXXX escape, a surrogate pair above U+FFFF. Such a
// rune can only be inside a string, where the escape decodes back to it, so
// the document means exactly what it did.
func escapeUnprintable(encoded []byte) []byte {
	out := make([]byte, 0, len(encoded))
	for len(encoded) > 0 {
		r, size := utf8.DecodeRune(encoded)
		switch {
		case r == utf8.RuneError && size == 1:
			// Not UTF-8: the encoder never writes that, but a raw byte must
			// not get through if something else ever does.
			out = append(out, `\ufffd`...)
		case unicode.IsPrint(r):
			out = append(out, encoded[:size]...)
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		encoded = encoded[size:]
	}
	return out
}

// exitCodeFor maps an error to its documented exit code.
func exitCodeFor(err error) int {
	var coded *codedError
	if errors.As(err, &coded) {
		return coded.code
	}

	var apiErr *mailvault.Error
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case mailvault.CodeUnauthorized, mailvault.CodeForbidden:
			return exitUnauthorized
		case mailvault.CodeNotFound:
			return exitNotFound
		case mailvault.CodeConflict, mailvault.CodeLastKey:
			return exitConflict
		case mailvault.CodeValidation:
			return exitValidation
		case mailvault.CodeVerificationFailed:
			return exitUnverified
		case mailvault.CodeEndpointNotVerified:
			return exitEndpointUnverified
		case mailvault.CodeDomainContested:
			return exitContested
		case mailvault.CodeDNSUnavailable, mailvault.CodeInternal, mailvault.CodeTooManyRequests:
			return exitUnavailable
		default:
			return exitFailure
		}
	}

	// No key configured is an authentication problem, not a usage one: the
	// command was right, the credential is absent.
	if errors.Is(err, mailvault.ErrNoAPIKey) {
		return exitUnauthorized
	}

	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return exitUnavailable
	}
	return exitFailure
}

// errorCodeFor is the machine-readable code used in --output json mode.
func errorCodeFor(err error) string {
	var coded *codedError
	if errors.As(err, &coded) {
		return coded.kind
	}
	var apiErr *mailvault.Error
	if errors.As(err, &apiErr) {
		return apiErr.Code
	}
	if errors.Is(err, mailvault.ErrNoAPIKey) {
		return mailvault.CodeUnauthorized
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "network"
	}
	return "internal"
}

// errorMessageFor is the human-readable half of the error envelope: the
// API's own message where there is one, so the rendered envelope matches
// what the server said rather than repeating the code and status.
func errorMessageFor(err error) string {
	var apiErr *mailvault.Error
	if errors.As(err, &apiErr) {
		return apiErr.Message
	}
	return err.Error()
}
