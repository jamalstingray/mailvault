package cli

import (
	"errors"
	"fmt"
	"os/signal"
	"syscall"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/spf13/cobra"
)

// storeKey persists key, and the URL it belongs to, in the config file, then
// makes it this invocation's credential so a later step can use it.
func (g *globals) storeKey(key string) error {
	cfg := g.fileConfig
	cfg.APIURL = g.apiURL
	cfg.APIKey = key
	if err := SaveConfig(g.configPath, cfg); err != nil {
		return configError(err)
	}
	g.fileConfig = cfg
	g.apiKey = key
	return nil
}

// outliveClosedPipe makes a write to a pipe nobody reads fail with an error
// in place of ending the process.
//
// Go ends a program with SIGPIPE when it writes to its own stdout or stderr
// and the reader has gone. That is right for a listing piped into head, and
// wrong for a command whose output is the only showing of a key: it would
// die on the first line it printed, with the account or key already made on
// the server and nothing said about it. The commands that are handed a new
// key call this before they ask for it.
func outliveClosedPipe() {
	signal.Ignore(syscall.SIGPIPE)
}

// printNewKey shows a freshly minted key. The key goes to stdout, because it
// is the command's payload and a caller may pipe it; the warning goes to
// stderr, because it is for a human. Where the key ended up is printed by the
// caller, once it knows.
//
// The error is the write of the key itself failing: a closed pipe, a full
// disk behind a redirect. It is the one write here that must not be lost
// quietly, since the server cannot show the key a second time.
func (g *globals) printNewKey(key string) error {
	p := g.printer()
	p.Notef("")
	p.Notef("Your API key. It is shown once and the server cannot show it again:")
	_, err := fmt.Fprintln(g.stdout, key)
	p.Notef("")
	return err
}

// outputError is a command that did what it was asked and then could not
// write the result. It exits 1: the caller did not get its output, and must
// not take the silence for success.
func outputError(err error) error {
	return fmt.Errorf("writing the output: %w", err)
}

// reportRegistration says where the key of an account that was just created
// ended up, given what became of showing it and of storing it, and returns
// the command's error.
//
// The two are tried independently, because either can fail alone and the
// account exists either way: its email is taken, and registering again is
// refused. What the user needs to hear is whether a copy of the key
// survives and where. The key itself is never written to stderr to make up
// for a failed stdout: stderr is where logs are collected.
func (g *globals) reportRegistration(email string, showErr, storeErr error) error {
	p := g.printer()
	switch {
	case showErr == nil && storeErr == nil:
		if !p.json {
			p.Notef("Stored in %s.", g.configPath)
		}
		return nil

	case showErr == nil:
		p.Notef("Warning: the API key above could not be saved to %s: %v", g.configPath, storeErr)
		p.Notef("It was printed above and nowhere else. Store it yourself, then pass it with --api-key or: mailvault login")
		return storeErr

	case storeErr == nil:
		p.Notef("Warning: the account was created, but its API key could not be written to the output: %v", showErr)
		p.Notef("Nothing is lost: the key is stored in %s and later commands use it. Do not register again.", g.configPath)
		return outputError(showErr)
	}

	p.Notef("The account %s was created, but its API key is lost:", email)
	p.Notef("it could not be written to the output (%v), nor saved to %s (%v).", showErr, g.configPath, storeErr)
	p.Notef("The server cannot show it again, and this email is now registered.")
	p.Notef("Whoever runs the server can issue the account another key: mailvaultd issue-key %s", email)
	return outputError(showErr)
}

func newRegisterCmd(g *globals) *cobra.Command {
	var email, token string

	cmd := &cobra.Command{
		Use:   "register",
		Short: "Create an account on this server and store its API key",
		Long: "Create an account and store the API key it returns.\n\n" +
			"A server may require a registration token, which its operator issues; pass it with --token.",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if email == "" {
				return usagef("--email is required")
			}
			c, err := g.client()
			if err != nil {
				return err
			}

			outliveClosedPipe()
			user, key, err := c.Register(cmd.Context(), email, token)
			var apiErr *mailvault.Error
			if errors.As(err, &apiErr) && apiErr.Code == mailvault.CodeConflict {
				// Most often a second try after a first one that looked
				// like it failed. The account is there; what is in doubt
				// is who holds its key.
				p := g.printer()
				p.Notef("An account for %s already exists on this server, so nothing was created.", email)
				p.Notef("If its key is stored here, this works: mailvault whoami. With the key at hand: mailvault login")
				p.Notef("If the key is lost, whoever runs the server can issue another: mailvaultd issue-key %s", email)
			}
			if err != nil {
				return err
			}

			// The server mints this plaintext once and can never show it
			// again, and the account exists from here on: its email is
			// taken. So the key is stored first, before a single byte is
			// written to an output that may have no reader, and it is
			// shown whether or not storing it worked. A config file that
			// cannot be written must not take the only copy of the
			// credential with it, and neither must an output that cannot.
			storeErr := g.storeKey(key)

			p := g.printer()
			var showErr error
			if p.json {
				showErr = p.JSON(struct {
					User   mailvault.User `json:"user"`
					APIKey string         `json:"api_key"`
				}{User: user, APIKey: key})
			} else {
				p.Fields("email:", user.Email, "id:", user.ID)
				showErr = g.printNewKey(key)
			}
			return g.reportRegistration(user.Email, showErr, storeErr)
		},
	}

	cmd.Flags().StringVar(&email, "email", "", "email address for the new account")
	cmd.Flags().StringVar(&token, "token", "", "registration token, if this server requires one")
	return cmd
}

func newLoginCmd(g *globals) *cobra.Command {
	var key string

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Store an API key for this server after checking it works",
		Long: "Store an API key so later commands need no flags.\n\n" +
			"The key is checked against the server before it is written, so a typo fails here " +
			"rather than on your next command. With no --api-key the key is read from the " +
			"terminal without echoing, or from stdin when piped.",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if key == "" {
				entered, err := g.readSecret("API key: ")
				if err != nil {
					return err
				}
				key = entered
			}
			if key == "" {
				return usagef("no api key given: pass --api-key, or provide one on stdin")
			}

			// Validate with the entered key, not whatever was configured.
			g.apiKey = key
			c, err := g.client()
			if err != nil {
				return err
			}
			user, err := c.Me(cmd.Context())
			if err != nil {
				return err
			}
			if err := g.storeKey(key); err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(struct {
					User mailvault.User `json:"user"`
				}{User: user})
			}
			p.Notef("Logged in as %s. Key stored in %s.", user.Email, g.configPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&key, "api-key", "", "the API key to store; read from stdin or the terminal if omitted")
	return cmd
}

func newLogoutCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Remove the stored API key from this machine",
		Long: "Remove the stored API key.\n\n" +
			"This deletes the local copy only. The key remains valid on the server until it is " +
			"revoked with: mailvault keys revoke <id>",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(*cobra.Command, []string) error {
			cfg := g.fileConfig
			cfg.APIKey = ""
			if err := SaveConfig(g.configPath, cfg); err != nil {
				return configError(err)
			}

			p := g.printer()
			p.Notef("Removed the stored API key from %s.", g.configPath)
			p.Notef("That key is still valid on the server. To end it: mailvault keys revoke <id>")
			if p.json {
				return p.OK()
			}
			return nil
		},
	}
}

func newWhoamiCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the account the stored key belongs to",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			user, err := c.Me(cmd.Context())
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(struct {
					User mailvault.User `json:"user"`
				}{User: user})
			}
			p.Fields(
				"email:", user.Email,
				"id:", user.ID,
				"registered:", formatTime(user.CreatedAt),
			)
			return nil
		},
	}
}

func newKeysCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "Manage the API keys on your account",
		Args:  groupArgs,
		RunE:  groupRunE,
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List your keys",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			keys, err := c.ListKeys(cmd.Context())
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				if keys == nil {
					keys = []mailvault.APIKey{}
				}
				return p.JSON(keys)
			}
			if len(keys) == 0 {
				p.Notef("No keys.")
				return nil
			}
			rows := make([][]string, 0, len(keys))
			for _, k := range keys {
				rows = append(rows, []string{k.ID, k.Name, formatTime(k.CreatedAt), formatTimePtr(k.LastUsedAt)})
			}
			p.Table([]string{"ID", "NAME", "CREATED", "LAST USED"}, rows)
			return nil
		},
	}

	newKey := &cobra.Command{
		Use:   "new <name>",
		Short: "Mint an additional API key",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			outliveClosedPipe()
			key, err := c.CreateKey(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			// Deliberately not stored: this key is for somewhere else, and
			// overwriting the working credential would be a surprise. So
			// the output is the key's only copy, and a write that fails
			// has to be said: the key exists on the server all the same.
			p := g.printer()
			var showErr error
			if p.json {
				showErr = p.JSON(key)
			} else {
				p.Fields("id:", key.ID, "name:", key.Name)
				p.Notef("")
				p.Notef("The new API key. It is shown once and the server cannot show it again:")
				_, showErr = fmt.Fprintln(g.stdout, key.Key)
			}
			if showErr != nil {
				p.Notef("Warning: key %s (%q) was created, but it could not be written to the output: %v", key.ID, key.Name, showErr)
				p.Notef("It cannot be shown again. Revoke it, then create another: mailvault keys revoke %s", key.ID)
				return outputError(showErr)
			}
			return nil
		},
	}

	var force bool
	revoke := &cobra.Command{
		Use:   "revoke <key-id>",
		Short: "Revoke one of your keys, including the one in use",
		Long: "Revoke a key by id, as shown by: mailvault keys list\n\n" +
			"Keys are addressed by id rather than name because names are not unique.\n\n" +
			"The last key on the account is a special case. Once it is revoked nobody\n" +
			"can sign in to the account again, and only whoever operates the server can\n" +
			"issue it a new key. The server refuses that revocation unless it is forced,\n" +
			"so this command asks first, or takes --force where there is no terminal to\n" +
			"ask on. To replace a key, create the new one before revoking the old.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}

			// The plain request goes first even with --force: only the
			// server knows whether this key is the last, and a script that
			// always passes --force should not be told its account is
			// locked when it is not.
			last := false
			err = c.RevokeKey(cmd.Context(), args[0])
			var apiErr *mailvault.Error
			if errors.As(err, &apiErr) && apiErr.Code == mailvault.CodeLastKey {
				last = true
				if err := g.confirm("revoke the last key on this account, leaving no way to sign in to it", force); err != nil {
					return err
				}
				err = c.ForceRevokeKey(cmd.Context(), args[0])
			}
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.OK()
			}
			p.Notef("Revoked key %s.", args[0])
			if last {
				p.Notef("The account has no key left. Whoever operates the server can issue a new one.")
			}
			return nil
		},
	}
	revoke.Flags().BoolVar(&force, "force", false, "revoke the account's last key without asking")

	cmd.AddCommand(list, newKey, revoke)
	return cmd
}
