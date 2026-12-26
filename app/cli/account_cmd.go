package cli

import (
	"errors"
	"fmt"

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

// printNewKey shows a freshly minted key. The key goes to stdout, because it
// is the command's payload and a caller may pipe it; the warning goes to
// stderr, because it is for a human. Where the key ended up is printed by the
// caller, once it knows.
func (g *globals) printNewKey(key string) {
	p := g.printer()
	p.Notef("")
	p.Notef("Your API key. It is shown once and the server cannot show it again:")
	_, _ = fmt.Fprintln(g.stdout, key)
	p.Notef("")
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

			user, key, err := c.Register(cmd.Context(), email, token)
			if err != nil {
				return err
			}

			// The server mints this plaintext once and can never show it
			// again, so it reaches stdout before anything that can fail. A
			// config file that cannot be written - a read-only filesystem, an
			// unwritable HOME, a full disk - must not take the only copy of
			// the credential with it, leaving an account whose email is now
			// taken and whose key is gone.
			p := g.printer()
			if p.json {
				if err := p.JSON(struct {
					User   mailvault.User `json:"user"`
					APIKey string         `json:"api_key"`
				}{User: user, APIKey: key}); err != nil {
					return err
				}
			} else {
				p.Fields("email:", user.Email, "id:", user.ID)
				g.printNewKey(key)
			}

			if err := g.storeKey(key); err != nil {
				p.Notef("Warning: the API key above could not be saved to %s: %v", g.configPath, err)
				p.Notef("It was printed above and nowhere else. Store it yourself, then pass it with --api-key or: mailvault login")
				return err
			}
			if !p.json {
				p.Notef("Stored in %s.", g.configPath)
			}
			return nil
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
			key, err := c.CreateKey(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(key)
			}
			p.Fields("id:", key.ID, "name:", key.Name)
			// Deliberately not stored: this key is for somewhere else, and
			// overwriting the working credential would be a surprise.
			p.Notef("")
			p.Notef("The new API key. It is shown once and the server cannot show it again:")
			_, _ = fmt.Fprintln(g.stdout, key.Key)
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
