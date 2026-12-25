package cli

import (
	"fmt"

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

	var addURL, addKey, addFormat string
	var addNoEncrypt bool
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
			encrypt, ageRecipient, err := resolveEncryptFlags(addKey, addNoEncrypt)
			if err != nil {
				return err
			}
			c, err := g.client()
			if err != nil {
				return err
			}
			e, err := c.AddEndpoint(cmd.Context(), mailvault.AddEndpointInput{
				Name:         args[0],
				URL:          addURL,
				AgeRecipient: ageRecipient,
				Encrypt:      encrypt,
				Format:       addFormat,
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
		},
	}
	add.Flags().StringVar(&addURL, "url", "", "the https URL mail is posted to (required)")
	add.Flags().StringVar(&addKey, "key", "", "the endpoint's age public key (age1...)")
	add.Flags().StringVar(&addFormat, "format", "json", "payload format: json or raw")
	add.Flags().BoolVar(&addNoEncrypt, "no-encrypt", false, "send the payload unencrypted (signed only)")
	_ = add.MarkFlagRequired("url")

	list := &cobra.Command{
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

	show := &cobra.Command{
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

	verify := &cobra.Command{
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

	var updURL, updKey, updFormat string
	var updNoEncrypt bool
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
			if updKey != "" && updNoEncrypt {
				return usagef("--key and --no-encrypt cannot be combined: pass one or the other")
			}
			c, err := g.client()
			if err != nil {
				return err
			}
			e, err := resolveEndpoint(cmd.Context(), c, args[0])
			if err != nil {
				return err
			}

			// Everything not named on the command line is sent back as it
			// was just read, so the version it was read at goes with it: if
			// the endpoint is edited in between, the server refuses this
			// update instead of letting it undo that edit.
			in := mailvault.AddEndpointInput{
				Name:         e.Name,
				URL:          e.URL,
				AgeRecipient: e.AgeRecipient,
				Encrypt:      e.Encrypt,
				Format:       e.Format,
				Version:      e.Version,
			}
			if cmd.Flags().Changed("url") {
				in.URL = updURL
			}
			if cmd.Flags().Changed("format") {
				in.Format = updFormat
			}
			switch {
			case updNoEncrypt:
				in.Encrypt, in.AgeRecipient = false, ""
			case updKey != "":
				in.Encrypt, in.AgeRecipient = true, updKey
			}

			updated, err := c.UpdateEndpoint(cmd.Context(), e.ID, in)
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(updated)
			}
			printEndpointResult(g, updated)
			return nil
		},
	}
	update.Flags().StringVar(&updURL, "url", "", "the https URL mail is posted to")
	update.Flags().StringVar(&updKey, "key", "", "the endpoint's age public key (age1...)")
	update.Flags().StringVar(&updFormat, "format", "", "payload format: json or raw")
	update.Flags().BoolVar(&updNoEncrypt, "no-encrypt", false, "send the payload unencrypted (signed only)")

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

	cmd.AddCommand(add, list, show, verify, update, rm)
	return cmd
}
