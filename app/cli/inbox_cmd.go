package cli

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/mailvault/mailvault/pkg/mailvault/inboxcrypt"
	"github.com/spf13/cobra"
)

var inboxTableHeaders = []string{"NAME", "MESSAGES", "BYTES", "LAST SEQ", "RECIPIENT", "ID"}

func inboxRows(items []mailvault.Inbox) [][]string {
	rows := make([][]string, 0, len(items))
	for _, i := range items {
		rows = append(rows, []string{
			i.Name,
			strconv.Itoa(i.Messages),
			strconv.FormatInt(i.Bytes, 10),
			strconv.FormatInt(i.LastSeq, 10),
			i.AgeRecipient,
			i.ID,
		})
	}
	return rows
}

// printInbox renders one inbox, in either output mode.
func printInbox(g *globals, i mailvault.Inbox) error {
	p := g.printer()
	if p.json {
		return p.JSON(i)
	}
	p.Fields(
		"name:", i.Name,
		"recipient:", i.AgeRecipient,
		"messages:", strconv.Itoa(i.Messages),
		"bytes:", strconv.FormatInt(i.Bytes, 10),
		"last seq:", strconv.FormatInt(i.LastSeq, 10),
		"id:", i.ID,
		"created:", formatTime(i.CreatedAt),
		"updated:", formatTime(i.UpdatedAt),
	)
	return nil
}

// inboxFromArg is how a command that takes <name|id> finds its inbox.
func inboxFromArg(cmd *cobra.Command, g *globals, arg string) (*mailvault.Client, mailvault.Inbox, error) {
	c, err := g.client()
	if err != nil {
		return nil, mailvault.Inbox{}, err
	}
	i, err := resolveInbox(cmd.Context(), c, arg)
	if err != nil {
		return nil, mailvault.Inbox{}, err
	}
	return c, i, nil
}

func newInboxCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "inbox",
		Aliases: []string{"inboxes"},
		Short:   "Manage inboxes, which store mail encrypted to a key only you hold",
		Args:    groupArgs,
		RunE:    groupRunE,
	}
	cmd.AddCommand(
		newInboxAddCmd(g),
		newInboxListCmd(g),
		newInboxShowCmd(g),
		newInboxRmCmd(g),
		newInboxCursorCmd(g),
		newInboxMessagesCmd(g),
		newInboxReadCmd(g),
		newInboxWaitCmd(g),
		newInboxDropCmd(g),
	)
	return cmd
}

// checkRecipientFlag lets only a public key through to the server, which would
// by then have anything else it refused. The value is never echoed.
func checkRecipientFlag(value string) error {
	if inboxcrypt.ValidateRecipient(value) == nil {
		return nil
	}
	if strings.Contains(strings.ToUpper(value), "AGE-SECRET-KEY-") {
		return usagef("that is a secret key, and --recipient takes the public key (age1...). " +
			"It was not sent; treat it as exposed only if you have sent it anywhere else.")
	}
	return usagef("--recipient is not an age recipient: pass the public key (age1...)")
}

// noteKeptKey says what became of a key file written for an inbox add that
// then failed with err. It is never deleted: an overlapping add of the same
// name would be using it, and it may be the only key to that run's inbox.
func noteKeptKey(p *printer, path string, err error) {
	// Only a refusal says the inbox was not created: a server error or a lost
	// answer can follow a create that worked.
	var apiErr *mailvault.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode >= http.StatusInternalServerError {
		p.Notef("The inbox may not have been created (check: mailvault inbox list). The new key file was kept: %s", path)
		return
	}
	p.Notef("The inbox was not created. The new key file was kept: %s", path)
	if apiErr.Code == mailvault.CodeConflict {
		p.Notef("This key does not open the existing inbox, unless another inbox add for the same name was running at the same time.")
	}
}

func newInboxAddCmd(g *globals) *cobra.Command {
	var recipient string
	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Create an inbox and its key",
		Long: "Create an inbox. Mail stored in it is encrypted to a key only you hold; we cannot " +
			"decrypt what we store.\n\n" +
			"The key is generated on this machine and written to inboxes/<name>.key beside the " +
			"config file; only its public half is sent. If that file already exists it is used " +
			"as it is. Back it up: without it the mail in the inbox cannot be read by anyone.\n\n" +
			"--recipient registers an age public key made elsewhere, and writes no file.\n\n" +
			"Attach an address to the inbox with: mailvault addr add @example.com --inbox <name>.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := checkInboxName(name); err != nil {
				return err
			}
			generate := !cmd.Flags().Changed("recipient")
			if !generate {
				if err := checkRecipientFlag(recipient); err != nil {
					return err
				}
				recipient = strings.TrimSpace(recipient)
			}
			c, err := g.client()
			if err != nil {
				return err
			}

			// The key is on disk before the server learns of the inbox, so no
			// inbox can exist whose key a failed write lost.
			var created bool
			if generate {
				recipient, created, err = ensureInboxKey(g, name, time.Now())
				if err != nil {
					return err
				}
			}
			i, err := c.AddInbox(cmd.Context(), name, recipient)
			if err != nil {
				if created {
					noteKeptKey(g.printer(), inboxKeyPath(g, name), err)
				}
				return err
			}

			if generate {
				p := g.printer()
				if created {
					p.Notef("Secret key written to %s", inboxKeyPath(g, name))
				} else {
					p.Notef("Using the existing secret key at %s", inboxKeyPath(g, name))
				}
				p.Notef("Back it up: if it is lost, the mail in this inbox cannot be read by anyone.")
			}
			return printInbox(g, i)
		},
	}
	add.Flags().StringVar(&recipient, "recipient", "", "use this age public key (age1...) instead of generating one")
	return add
}

func newInboxListCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List your inboxes",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			items, err := c.ListInboxes(cmd.Context())
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				if items == nil {
					items = []mailvault.Inbox{}
				}
				return p.JSON(items)
			}
			if len(items) == 0 {
				p.Notef("No inboxes. Add one with: mailvault inbox add main")
				return nil
			}
			p.Table(inboxTableHeaders, inboxRows(items))
			return nil
		},
	}
}

func newInboxShowCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "show <name|id>",
		Short: "Show one inbox",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, i, err := inboxFromArg(cmd, g, args[0])
			if err != nil {
				return err
			}
			return printInbox(g, i)
		},
	}
}

func newInboxRmCmd(g *globals) *cobra.Command {
	var force bool
	rm := &cobra.Command{
		Use:     "rm <name|id>",
		Aliases: []string{"remove", "delete"},
		Short:   "Delete an inbox and its mail",
		Long: "Delete an inbox and the mail stored in it, and detach it from every address. " +
			"The local key file is left in place.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, i, err := inboxFromArg(cmd, g, args[0])
			if err != nil {
				return err
			}
			if err := g.confirm(fmt.Sprintf("remove inbox %s and delete all mail in it", i.Name), force); err != nil {
				return err
			}
			if err := c.DeleteInbox(cmd.Context(), i.ID); err != nil {
				return err
			}

			p := g.printer()
			p.Notef("Removed inbox %s.", i.Name)
			// The name is the server's, so it is checked before it goes in a path.
			if validInboxName(i.Name) {
				path := inboxKeyPath(g, i.Name)
				if _, err := os.Stat(path); err == nil {
					p.Notef("The key file was left in place: %s", path)
				}
			}
			if p.json {
				return p.OK()
			}
			return nil
		},
	}
	rm.Flags().BoolVar(&force, "force", false, "do not ask for confirmation")
	return rm
}

func newInboxCursorCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "cursor <name|id>",
		Short: "Print the sequence number of the newest message",
		Long: "Print the highest sequence number the inbox has given out, 0 for a new inbox. " +
			"Record it before causing mail to be sent, then pass it as --since to see only " +
			"what arrived afterwards.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, i, err := inboxFromArg(cmd, g, args[0])
			if err != nil {
				return err
			}
			p := g.printer()
			if p.json {
				return p.JSON(map[string]int64{"cursor": i.LastSeq})
			}
			_, err = fmt.Fprintln(g.stdout, i.LastSeq)
			return err
		},
	}
}

// checkToFlag refuses a --to that was given but is empty, as from an unset
// shell variable: the API would take it for no filter at all.
func checkToFlag(cmd *cobra.Command, to string) error {
	if cmd.Flags().Changed("to") && strings.TrimSpace(to) == "" {
		return usagef("--to is empty")
	}
	return nil
}

func newInboxMessagesCmd(g *globals) *cobra.Command {
	var opts mailvault.ListInboxMessagesOptions
	messages := &cobra.Command{
		Use:   "messages <name|id>",
		Short: "List the messages in an inbox",
		Long: "List the messages in an inbox, oldest first: sequence number, recipient, time and " +
			"size. It needs no key, because nothing is decrypted.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkToFlag(cmd, opts.To); err != nil {
				return err
			}
			c, i, err := inboxFromArg(cmd, g, args[0])
			if err != nil {
				return err
			}
			page, err := c.ListInboxMessages(cmd.Context(), i.ID, opts)
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				if page.Messages == nil {
					page.Messages = []mailvault.InboxMessage{}
				}
				return p.JSON(page)
			}
			if len(page.Messages) == 0 {
				p.Notef("No messages.")
				return nil
			}
			rows := make([][]string, 0, len(page.Messages))
			for _, m := range page.Messages {
				rows = append(rows, []string{
					strconv.FormatInt(m.Seq, 10),
					m.Recipient,
					formatTime(m.ReceivedAt),
					strconv.Itoa(m.Size),
				})
			}
			p.Table([]string{"SEQ", "TO", "RECEIVED", "SIZE"}, rows)
			return nil
		},
	}
	messages.Flags().StringVar(&opts.To, "to", "", "only messages received for this address")
	messages.Flags().Int64Var(&opts.Since, "since", 0, "only messages after this sequence number")
	messages.Flags().IntVar(&opts.Limit, "limit", 0, "at most this many messages (default: the server's)")
	return messages
}

func parseSeq(arg string) (int64, error) {
	seq, err := strconv.ParseInt(arg, 10, 64)
	if err != nil || seq < 1 {
		return 0, usagef("%q is not a message sequence number", arg)
	}
	return seq, nil
}

func newInboxDropCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "drop <name|id> <seq>",
		Short: "Delete one message",
		Args:  usageArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			seq, err := parseSeq(args[1])
			if err != nil {
				return err
			}
			c, i, err := inboxFromArg(cmd, g, args[0])
			if err != nil {
				return err
			}
			if err := c.DeleteInboxMessage(cmd.Context(), i.ID, seq); err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.OK()
			}
			p.Notef("Deleted message %d from inbox %s.", seq, i.Name)
			return nil
		},
	}
}
