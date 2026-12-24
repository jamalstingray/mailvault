package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/mailvault/mailvault/pkg/mailvault/inboxcrypt"
	"github.com/spf13/cobra"
)

const (
	// maxPoll is the longest wait asked of the server in one request. The
	// server may answer sooner: it has a limit of its own.
	maxPoll = 30 * time.Second

	// pollPause is the least time between two requests of one wait, for a
	// server that answers at once.
	pollPause = time.Second
)

const identityFlagUsage = "read the inbox's secret key from this file (default: " + inboxIdentityEnv +
	", then the key file beside the config file)"

// inboxReader opens and prints the messages of one inbox.
type inboxReader struct {
	g        *globals
	client   *mailvault.Client
	inbox    mailvault.Inbox
	identity string
	source   string // where identity came from, for an error to name
}

// newInboxReader finds the inbox arg names and loads its key, so that a key
// that is missing, unusable or another inbox's fails before anything is
// fetched or waited for.
func newInboxReader(cmd *cobra.Command, g *globals, arg, identityPath string) (*inboxReader, error) {
	c, i, err := inboxFromArg(cmd, g, arg)
	if err != nil {
		return nil, err
	}
	identity, err := loadIdentity(g, identityPath, i.Name)
	if err != nil {
		return nil, err
	}
	source := identitySource(g, identityPath, i.Name)
	recipient, err := inboxcrypt.Recipient(identity)
	if err != nil {
		return nil, err
	}
	if recipient != i.AgeRecipient {
		return nil, fmt.Errorf("this identity does not decrypt the inbox's mail: the key from %s does not belong to inbox %s",
			source, i.Name)
	}
	return &inboxReader{
		g:        g,
		client:   c,
		inbox:    i,
		identity: identity,
		source:   source,
	}, nil
}

// identitySource names the place loadIdentity, given the same arguments, took
// the identity from.
func identitySource(g *globals, flagPath, name string) string {
	switch {
	case flagPath != "":
		return flagPath
	case strings.TrimSpace(os.Getenv(inboxIdentityEnv)) != "":
		return inboxIdentityEnv
	default:
		return inboxKeyPath(g, name)
	}
}

// print fetches message seq, decrypts it and writes it to stdout. A nil error
// means that all of it was written.
func (r *inboxReader) print(ctx context.Context, seq int64) error {
	m, err := r.client.GetInboxMessage(ctx, r.inbox.ID, seq)
	if err != nil {
		return err
	}
	plaintext, err := inboxcrypt.Decrypt(m.Ciphertext, r.identity)
	if errors.Is(err, inboxcrypt.ErrWrongKey) {
		return fmt.Errorf("message %d does not decrypt with this identity: the key from %s does not belong to inbox %s",
			seq, r.source, r.inbox.Name)
	}
	if err != nil {
		// The cause can quote the stored bytes, so it is not shown.
		return fmt.Errorf("message %d in inbox %s does not decrypt: it is damaged, or the key from %s is not the inbox's",
			seq, r.inbox.Name, r.source)
	}

	// Both failures below can quote the message, so neither is shown. A JSON
	// null decodes without one, into a nil map.
	var fields map[string]json.RawMessage
	err = json.Unmarshal(plaintext, &fields)
	payload, parseErr := inboxcrypt.Parse(plaintext)
	if err != nil || parseErr != nil || fields == nil {
		return fmt.Errorf("message %d in inbox %s was decrypted, but its content is not in a format this version reads",
			seq, r.inbox.Name)
	}

	p := r.g.printer()
	if !p.json {
		_, err := io.WriteString(p.out, renderMessage(payload))
		return err
	}
	if fields["seq"], err = json.Marshal(seq); err != nil {
		return err
	}
	if fields["inbox"], err = json.Marshal(r.inbox.Name); err != nil {
		return err
	}
	return p.JSON(fields)
}

// renderMessage is a message as text mode shows it. All of it is the sender's
// choice, so all of it is made safe for a terminal.
func renderMessage(m inboxcrypt.Payload) string {
	from := m.Envelope.MailFrom
	if len(m.Message.From) > 0 {
		from = m.Message.From[0].Address
		if name := m.Message.From[0].Name; name != "" {
			from = fmt.Sprintf("%s <%s>", name, from)
		}
	}

	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "recipient: %s\n", safeText(m.Recipient))
	_, _ = fmt.Fprintf(&b, "from:      %s\n", safeText(from))
	_, _ = fmt.Fprintf(&b, "subject:   %s\n", safeText(m.Message.Subject))
	_, _ = fmt.Fprintf(&b, "date:      %s\n", safeText(m.Message.Date))
	b.WriteString("\n")
	body := safeBody(m.Message.TextBody)
	b.WriteString(body)
	if body != "" && !strings.HasSuffix(body, "\n") {
		b.WriteString("\n")
	}
	return b.String()
}

// safeBody is safeText for text of many lines: line ends, written as "\n", and
// tabs are kept.
func safeBody(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, line := range lines {
		lines[i] = safeLine(strings.Split(line, "\t"))
	}
	return strings.Join(lines, "\n")
}

// wait returns the seq of the first message after since for the address to,
// or for any address if to is empty. It asks again until budget has passed,
// and always at least once.
func (r *inboxReader) wait(ctx context.Context, to string, since int64, budget time.Duration) (int64, error) {
	deadline := time.Now().Add(budget)
	// The server refuses a wait when the account holds too many already, but
	// never a plain check, so the last check succeeds even if every wait was
	// refused. That is a failure to wait, not an absence of mail.
	var refused error
	var waited bool
	for {
		start := time.Now()
		remaining := deadline.Sub(start)
		poll := pollWait(remaining)
		page, err := r.client.ListInboxMessages(ctx, r.inbox.ID, mailvault.ListInboxMessagesOptions{
			Since: since, To: to, Limit: 1, Wait: poll,
		})
		var apiErr *mailvault.Error
		if errors.As(err, &apiErr) && apiErr.Code == mailvault.CodeTooManyRequests {
			if remaining <= 0 {
				return 0, err
			}
			refused = err
			if err := sleep(ctx, min(pollPause, remaining)); err != nil {
				return 0, err
			}
			continue
		}
		if err != nil {
			return 0, err
		}
		if len(page.Messages) > 0 {
			return page.Messages[0].Seq, nil
		}
		waited = waited || poll > 0

		if !time.Now().Before(deadline) {
			if refused != nil && !waited {
				return 0, refused
			}
			return 0, &codedError{code: exitNoMail, kind: "no_mail",
				err: fmt.Errorf("no matching message arrived in inbox %s within %s", r.inbox.Name, budget)}
		}
		if err := sleep(ctx, min(pollPause-time.Since(start), time.Until(deadline))); err != nil {
			return 0, err
		}
	}
}

// pollWait is how long to ask the server to hold one request with remaining
// left to wait. The API counts in whole seconds; rounding up here rather than
// in the client makes the request's timeout cover what the server is asked.
func pollWait(remaining time.Duration) time.Duration {
	if remaining <= 0 {
		return 0
	}
	return min((remaining + time.Second - 1).Truncate(time.Second), maxPoll)
}

// sleep pauses for d, or until ctx ends, which is an error.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func newInboxReadCmd(g *globals) *cobra.Command {
	var identityPath string
	read := &cobra.Command{
		Use:   "read <name|id> <seq>",
		Short: "Decrypt and print one message",
		Long: "Fetch one message, decrypt it on this machine and print it. With --output json it " +
			"is the whole decrypted payload, with the message's seq and the inbox's name added.",
		Args: usageArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			seq, err := parseSeq(args[1])
			if err != nil {
				return err
			}
			r, err := newInboxReader(cmd, g, args[0], identityPath)
			if err != nil {
				return err
			}
			return r.print(cmd.Context(), seq)
		},
	}
	read.Flags().StringVar(&identityPath, "identity", "", identityFlagUsage)
	return read
}

func newInboxWaitCmd(g *globals) *cobra.Command {
	var (
		identityPath string
		to           string
		since        int64
		budget       time.Duration
		consume      bool
	)
	wait := &cobra.Command{
		Use:   "wait <name|id>",
		Short: "Wait for a message, then decrypt and print it",
		Long: "Print the first message after --since, waiting up to --wait for one to arrive. " +
			"The output is that of inbox read. If nothing arrives the exit code is 9.\n\n" +
			"Take --since from mailvault inbox cursor before causing mail to be sent, or use " +
			"--consume to delete each message once it is printed.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkToFlag(cmd, to); err != nil {
				return err
			}
			r, err := newInboxReader(cmd, g, args[0], identityPath)
			if err != nil {
				return err
			}
			seq, err := r.wait(cmd.Context(), to, since, budget)
			if err != nil {
				return err
			}
			if err := r.print(cmd.Context(), seq); err != nil {
				return err
			}
			if !consume {
				return nil
			}
			if err := r.client.DeleteInboxMessage(cmd.Context(), r.inbox.ID, seq); err != nil {
				g.printer().Notef("Message %d was printed but could not be deleted.", seq)
				return err
			}
			return nil
		},
	}
	wait.Flags().StringVar(&to, "to", "", "only a message received for this address")
	wait.Flags().Int64Var(&since, "since", 0, "only a message after this sequence number")
	wait.Flags().DurationVar(&budget, "wait", 2*time.Minute, "how long to wait in all; 0 checks once")
	wait.Flags().BoolVar(&consume, "consume", false, "delete the message once it is printed")
	wait.Flags().StringVar(&identityPath, "identity", "", identityFlagUsage)
	return wait
}
