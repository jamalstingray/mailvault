package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/spf13/cobra"
)

// endpointTableHeaders is shared by every command that renders an endpoint
// as a table row, so add, list, show, verify and update all present the
// same columns in the same order.
var endpointTableHeaders = []string{"NAME", "URL", "FORMAT", "ENCRYPTION", "STATE", "HEALTH"}

// endpointRows renders endpoints as table rows. Health is shown because an
// endpoint is never disabled automatically (there is no such state - see
// domain/endpoint's own comment on that): surfacing consecutive failures
// here is the only way an operator learns their webhook has stopped
// answering.
func endpointRows(items []mailvault.Endpoint) [][]string {
	rows := make([][]string, 0, len(items))
	for _, e := range items {
		encryption := "age"
		if !e.Encrypt {
			encryption = "none"
		}
		health := "ok"
		switch {
		case e.ConsecutiveFailures > 0 && e.LastError != "":
			health = fmt.Sprintf("%d failures - %s", e.ConsecutiveFailures, e.LastError)
		case e.ConsecutiveFailures > 0:
			health = fmt.Sprintf("%d failures", e.ConsecutiveFailures)
		}
		rows = append(rows, []string{e.Name, e.URL, e.Format, encryption, e.State, health})
	}
	return rows
}

// printPendingHelp tells the operator exactly what their endpoint has to do
// to verify - the same way the CLI already prints the DNS records a pending
// domain needs (see printMXRecord) rather than making them go find it
// themselves. "pending" alone is not actionable, and a non-answering
// endpoint is the single most likely thing to go wrong here.
//
// The token is never the real one: the API does not return it (see
// app/api's endpointJSON comment - exposing it would let anyone who reads a
// response replay a verification), so this shows the shape of the exchange,
// not a value to copy.
func printPendingHelp(g *globals, e mailvault.Endpoint) {
	_, _ = fmt.Fprintln(g.stdout, "")
	_, _ = fmt.Fprintln(g.stdout, "This endpoint is pending: it has not answered its verification challenge yet.")
	_, _ = fmt.Fprintln(g.stdout, "MailVault posts this to it:")
	_, _ = fmt.Fprintln(g.stdout, "")
	_, _ = fmt.Fprintf(g.stdout, "  POST %s\n", e.URL)
	_, _ = fmt.Fprintf(g.stdout, "  {\"type\":\"endpoint.verify\",\"token\":\"<token>\",\"endpoint\":%q}\n", e.Name)
	_, _ = fmt.Fprintln(g.stdout, "")
	_, _ = fmt.Fprintln(g.stdout, "It must reply 2xx with the same token, and nothing else:")
	_, _ = fmt.Fprintln(g.stdout, "")
	_, _ = fmt.Fprintln(g.stdout, `  {"token":"<token>"}`)
	_, _ = fmt.Fprintln(g.stdout, "")
	_, _ = fmt.Fprintf(g.stdout, "Then run:  mailvault endpoint verify %s\n", e.Name)
}

// warnUnencrypted is the loud warning an operator gets every time an
// unencrypted endpoint is shown. The payload is still signed, but signed is
// not the same as private: anything that can see the request can read the
// mail, and this is the only thing standing between that and an operator's
// wrong assumption.
func warnUnencrypted(g *globals, e mailvault.Endpoint) {
	p := g.printer()
	p.Notef("")
	p.Notef("WARNING: payloads to %q are NOT encrypted.", e.Name)
	p.Notef("They are signed, so the receiver can confirm they came from MailVault, but")
	p.Notef("anything that can see the request can read the mail. Pass --key to encrypt it.")
}

// warnUnencryptedCount is list's counterpart to warnUnencrypted: one summary
// line for however many endpoints in items are unencrypted, not one per row,
// which would drown the table in repeats. list is the natural place an
// operator audits "is anything of mine going out unencrypted?", so it must
// carry the same loud language every other display path already has.
func warnUnencryptedCount(g *globals, items []mailvault.Endpoint) {
	n := 0
	for _, e := range items {
		if !e.Encrypt {
			n++
		}
	}
	if n == 0 {
		return
	}
	p := g.printer()
	p.Notef("")
	p.Notef("WARNING: %d endpoint(s) above are NOT encrypted.", n)
	p.Notef("They are signed, so the receiver can confirm they came from MailVault, but")
	p.Notef("anything that can see the request can read the mail. Pass --key to encrypt it.")
}

// printEndpointResult is the text-mode rendering shared by add, show,
// verify and update: the table row, the encryption warning when it
// applies, and the pending-verification instructions when they apply.
// Callers handle --output json themselves before reaching this, since a
// JSON consumer must see exactly one value on stdout.
func printEndpointResult(g *globals, e mailvault.Endpoint) {
	p := g.printer()
	p.Table(endpointTableHeaders, endpointRows([]mailvault.Endpoint{e}))
	if !e.Encrypt {
		warnUnencrypted(g, e)
	}
	if !e.Verified() {
		printPendingHelp(g, e)
	}
}

// resolveEncryptFlags turns --key and --no-encrypt into the encrypt/key
// pair AddEndpointInput needs, or a usage error. Encryption is the default,
// so --key is required unless the caller explicitly opts out; and the two
// flags are mutually exclusive, because a key that is not used is a key
// that misleads whoever later reads the config.
func resolveEncryptFlags(key string, noEncrypt bool) (encrypt bool, ageRecipient string, err error) {
	if noEncrypt && key != "" {
		return false, "", usagef("--key and --no-encrypt cannot be combined: pass one or the other")
	}
	if !noEncrypt && key == "" {
		return false, "", usagef("--key is required: pass your endpoint's age public key (age1...), or --no-encrypt to send the payload in the clear")
	}
	return !noEncrypt, key, nil
}

func newEndpointCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "endpoint",
		Aliases: []string{"endpoints"},
		Short:   "Manage the HTTP endpoints mail can be posted to",
		Args:    groupArgs,
		RunE:    groupRunE,
	}
	cmd.AddCommand(
		newEndpointAddCmd(g),
		newEndpointListCmd(g),
		newEndpointShowCmd(g),
		newEndpointVerifyCmd(g),
		newEndpointUpdateCmd(g),
		newEndpointRmCmd(g),
	)
	return cmd
}

// endpointAddFlags is what endpoint add was given besides the name.
type endpointAddFlags struct {
	url, key, format string
	noEncrypt        bool
}

func newEndpointAddCmd(g *globals) *cobra.Command {
	var f endpointAddFlags
	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Create an endpoint and attempt to verify it",
		Long: "Create an HTTP endpoint that mail can be delivered to, and immediately attempt " +
			"its verification handshake.\n\n" +
			"The payload is encrypted to --key, an age public key, before it leaves the server. " +
			"Pass --no-encrypt only if the receiver cannot hold a key: the payload is then sent " +
			"in the clear, signed but readable by anything that can see the request.\n\n" +
			"A handshake failure does not fail this command: the endpoint is stored pending, " +
			"and this prints what it must answer. Retry with: mailvault endpoint verify <name>.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEndpointAdd(cmd.Context(), g, args[0], f)
		},
	}
	add.Flags().StringVar(&f.url, "url", "", "the https URL mail is posted to (required)")
	add.Flags().StringVar(&f.key, "key", "", "the endpoint's age public key (age1...)")
	add.Flags().StringVar(&f.format, "format", "json", "payload format: json or raw")
	add.Flags().BoolVar(&f.noEncrypt, "no-encrypt", false, "send the payload unencrypted (signed only)")
	return add
}

// runEndpointAdd creates the endpoint called name.
func runEndpointAdd(ctx context.Context, g *globals, name string, f endpointAddFlags) error {
	// Checked here and not with cobra's MarkFlagRequired, whose error is not
	// a usage error to this CLI: it would exit 1 and be called "internal".
	if f.url == "" {
		return usagef("--url is required")
	}
	encrypt, ageRecipient, err := resolveEncryptFlags(f.key, f.noEncrypt)
	if err != nil {
		return err
	}
	c, err := g.client()
	if err != nil {
		return err
	}
	e, err := c.AddEndpoint(ctx, mailvault.AddEndpointInput{
		Name:         name,
		URL:          f.url,
		AgeRecipient: ageRecipient,
		Encrypt:      &encrypt,
		Format:       f.format,
	})
	if err != nil {
		return err
	}

	p := g.printer()
	if p.json {
		return p.JSON(e)
	}
	printEndpointResult(g, e)
	return nil
}

func newEndpointListCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List your endpoints",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			items, err := c.ListEndpoints(cmd.Context())
			if err != nil {
				return err
			}
			// The API lists oldest first, the order a listing can be read a
			// page at a time in. Someone looking for an endpoint looks for
			// its name.
			slices.SortFunc(items, func(a, b mailvault.Endpoint) int { return strings.Compare(a.Name, b.Name) })

			p := g.printer()
			if p.json {
				if items == nil {
					items = []mailvault.Endpoint{}
				}
				return p.JSON(items)
			}
			if len(items) == 0 {
				p.Notef("No endpoints. Add one with: mailvault endpoint add prod --url https://example.com/hook --key age1...")
				return nil
			}
			p.Table(endpointTableHeaders, endpointRows(items))
			warnUnencryptedCount(g, items)
			return nil
		},
	}
}

func newEndpointShowCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "show <name|id>",
		Short: "Show one endpoint",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			e, err := resolveEndpoint(cmd.Context(), c, args[0])
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(e)
			}
			printEndpointResult(g, e)
			return nil
		},
	}
}

func newEndpointVerifyCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "verify <name|id>",
		Short: "Re-run the verification handshake",
		Long: "Re-run the verification handshake against the endpoint's own URL.\n\n" +
			"A failed handshake is reported as an error naming what went wrong - unreachable, " +
			"wrong status, or a reply that did not echo the challenge token - and exits 10; " +
			"with --output json the error is endpoint_not_verified. The endpoint stays pending.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			e, err := resolveEndpoint(cmd.Context(), c, args[0])
			if err != nil {
				return err
			}
			verified, err := c.VerifyEndpoint(cmd.Context(), e.ID)
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(verified)
			}
			printEndpointResult(g, verified)
			return nil
		},
	}
}

// endpointUpdateFlags is what endpoint update was given besides the name. A
// flag that was not given leaves that setting as it is, so --url and
// --format also record whether they were given.
type endpointUpdateFlags struct {
	url, key, format string
	noEncrypt        bool

	urlGiven, formatGiven bool
}

func newEndpointUpdateCmd(g *globals) *cobra.Command {
	var f endpointUpdateFlags
	update := &cobra.Command{
		Use:   "update <name|id>",
		Short: "Change an endpoint's url, key, or format",
		Long: "Change an endpoint's configuration. Anything not named is preserved, the same way " +
			"mailvault addr set works.\n\n" +
			"Changing --url resets verification: the handshake is re-run against the new address, " +
			"and the endpoint goes back to pending until it answers.\n\n" +
			"--key and --no-encrypt are mutually exclusive; pass one to change the encryption " +
			"setting, or neither to leave it as it is.\n\n" +
			"If the endpoint is changed by someone else while this command runs, nothing is " +
			"written and it exits 5: run it again.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			f.urlGiven = cmd.Flags().Changed("url")
			f.formatGiven = cmd.Flags().Changed("format")
			return runEndpointUpdate(cmd.Context(), g, args[0], f)
		},
	}
	update.Flags().StringVar(&f.url, "url", "", "the https URL mail is posted to")
	update.Flags().StringVar(&f.key, "key", "", "the endpoint's age public key (age1...)")
	update.Flags().StringVar(&f.format, "format", "", "payload format: json or raw")
	update.Flags().BoolVar(&f.noEncrypt, "no-encrypt", false, "send the payload unencrypted (signed only)")
	return update
}

// change is e with the flags applied.
//
// Everything not named on the command line is sent back as it
// was just read, so the version it was read at goes with it: if
// the endpoint is edited in between, the server refuses this
// update instead of letting it undo that edit.
func (f endpointUpdateFlags) change(e mailvault.Endpoint) mailvault.AddEndpointInput {
	in := mailvault.AddEndpointInput{
		Name:         e.Name,
		URL:          e.URL,
		AgeRecipient: e.AgeRecipient,
		Encrypt:      new(e.Encrypt),
		Format:       e.Format,
		Version:      e.Version,
	}
	if f.urlGiven {
		in.URL = f.url
	}
	if f.formatGiven {
		in.Format = f.format
	}
	switch {
	case f.noEncrypt:
		in.Encrypt, in.AgeRecipient = new(false), ""
	case f.key != "":
		in.Encrypt, in.AgeRecipient = new(true), f.key
	}
	return in
}

// runEndpointUpdate changes the endpoint named by arg.
func runEndpointUpdate(ctx context.Context, g *globals, arg string, f endpointUpdateFlags) error {
	if f.key != "" && f.noEncrypt {
		return usagef("--key and --no-encrypt cannot be combined: pass one or the other")
	}
	c, err := g.client()
	if err != nil {
		return err
	}
	e, err := resolveEndpoint(ctx, c, arg)
	if err != nil {
		return err
	}
	updated, err := c.UpdateEndpoint(ctx, e.ID, f.change(e))
	if err != nil {
		return err
	}

	p := g.printer()
	if p.json {
		return p.JSON(updated)
	}
	printEndpointResult(g, updated)
	return nil
}

func newEndpointRmCmd(g *globals) *cobra.Command {
	var rmForce bool
	rm := &cobra.Command{
		Use:     "rm <name|id>",
		Aliases: []string{"remove", "delete"},
		Short:   "Delete an endpoint",
		Long:    "Delete an endpoint and detach it from every address it is attached to.",
		Args:    usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			e, err := resolveEndpoint(cmd.Context(), c, args[0])
			if err != nil {
				return err
			}
			if err := g.confirm(fmt.Sprintf("remove endpoint %s and detach it from every address using it", e.Name), rmForce); err != nil {
				return err
			}
			if err := c.DeleteEndpoint(cmd.Context(), e.ID); err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.OK()
			}
			p.Notef("Removed endpoint %s.", e.Name)
			return nil
		},
	}
	rm.Flags().BoolVar(&rmForce, "force", false, "do not ask for confirmation")
	return rm
}
