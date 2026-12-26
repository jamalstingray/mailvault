package cli

import (
	"fmt"
	"strconv"

	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/spf13/cobra"
)

// mxPriority is the preference number printed with the MX record. A domain
// served by one host conventionally uses 10, which leaves room either side for
// backups a future deployment might add.
const mxPriority = 10

// printDomainNextStep explains what a domain still needs before mail reaches
// it. This is the output the whole command exists for: the operator has to
// copy these strings into a DNS panel, and everything else on screen is
// secondary to that.
//
// Two records are needed and they are independent. The TXT record proves
// ownership. It is printed while the domain is not verified, and again for a
// verified domain whose record the server has stopped finding: it has to
// stay published, because it is what answers another account's claim. The MX
// record is what actually delivers mail, and is printed whenever the server
// has declared one — including after verification, which is precisely when
// it becomes the only thing left to do.
func (g *globals) printDomainNextStep(d mailvault.Domain) {
	g.warnAboutTheRecord(d)
	if d.Status != mailvault.StatusVerified || d.TXTMissingSince != nil {
		g.printTXTRecord(d)
	}
	g.printMXRecord(d)
	if d.Status != mailvault.StatusVerified {
		_, _ = fmt.Fprintln(g.stdout, "")
		_, _ = fmt.Fprintf(g.stdout, "Then run:  mailvault domain verify %s\n", d.Domain)
	}
}

// warnAboutTheRecord tells the account what the server has noticed about its
// claim since it was verified. It goes to stderr with the other messages, so
// stdout stays what it was; in JSON output the same facts are fields.
func (g *globals) warnAboutTheRecord(d mailvault.Domain) {
	p := g.printer()
	switch {
	case d.Status == mailvault.StatusSuperseded:
		p.Notef("Another account now holds %s: it proved its TXT record while yours was missing, and yours "+
			"stayed missing until the contest ended. Your addresses are kept and receive nothing. "+
			"To claim the domain back, publish your record again and verify.", d.Domain)
	case d.ContestedUntil != nil:
		p.Notef("Another account has proved its TXT record for %s and yours is missing. "+
			"No mail is being delivered for the domain: senders are asked to retry. "+
			"Publish your record again and run `mailvault domain verify %s`. "+
			"If it is still missing at %s, the domain passes to the other account.",
			d.Domain, d.Domain, formatTime(*d.ContestedUntil))
	case d.Status == mailvault.StatusVerified && d.TXTMissingSince != nil:
		p.Notef("The TXT record for %s has not been found since %s. Mail is still delivered, but "+
			"without the record another account that publishes its own can take the domain over. "+
			"Publish it again and run `mailvault domain verify %s`.",
			d.Domain, formatTime(*d.TXTMissingSince), d.Domain)
	}
}

// domainStatus is the status as `domain list` shows it: what the API says,
// with the one thing about a holder's record that should not wait for
// `domain show` to be seen.
func domainStatus(d mailvault.Domain) string {
	switch {
	case d.Status != mailvault.StatusVerified:
		return d.Status
	case d.ContestedUntil != nil:
		return d.Status + " (contested)"
	case d.TXTMissingSince != nil:
		return d.Status + " (record missing)"
	}
	return d.Status
}

// printTXTRecord prints the ownership proof the server will look for.
func (g *globals) printTXTRecord(d mailvault.Domain) {
	p := g.printer()
	_, _ = fmt.Fprintln(g.stdout, "")
	_, _ = fmt.Fprintln(g.stdout, "Publish this DNS TXT record to prove the domain is yours:")
	_, _ = fmt.Fprintln(g.stdout, "")
	p.Fields("  name:", d.DNS.TXTName, "  value:", d.DNS.TXTValue)
}

// printMXRecord prints where to point the domain's mail, and prints nothing at
// all when the server has not declared an MX host. Saying nothing is right
// there: a plausible but wrong MX record silently black-holes every message
// sent to the domain, which is far worse than an unanswered question.
func (g *globals) printMXRecord(d mailvault.Domain) {
	if d.DNS.MXHost == "" {
		return
	}
	p := g.printer()
	_, _ = fmt.Fprintln(g.stdout, "")
	_, _ = fmt.Fprintln(g.stdout, "Publish this DNS MX record so mail reaches the server:")
	_, _ = fmt.Fprintln(g.stdout, "")
	p.Fields(
		"  name:", d.Domain,
		"  priority:", strconv.Itoa(mxPriority),
		"  value:", d.DNS.MXHost,
	)
}

func newDomainCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "domain",
		Aliases: []string{"domains"},
		Short:   "Claim and verify the domains you receive mail for",
		Args:    groupArgs,
		RunE:    groupRunE,
	}
	cmd.AddCommand(
		newDomainAddCmd(g),
		newDomainListCmd(g),
		newDomainShowCmd(g),
		newDomainVerifyCmd(g),
		newDomainRmCmd(g),
	)
	return cmd
}

func newDomainAddCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "add <domain>",
		Short: "Claim a domain and print the TXT record that proves it is yours",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			d, err := c.AddDomain(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(d)
			}
			p.Fields("domain:", d.Domain, "id:", d.ID, "status:", d.Status)
			g.printDomainNextStep(d)
			return nil
		},
	}
}

func newDomainListCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the domains on your account",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			domains, err := c.ListDomains(cmd.Context())
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				if domains == nil {
					domains = []mailvault.Domain{}
				}
				return p.JSON(domains)
			}
			if len(domains) == 0 {
				p.Notef("No domains. Add one with: mailvault domain add example.com")
				return nil
			}
			rows := make([][]string, 0, len(domains))
			for _, d := range domains {
				rows = append(rows, []string{d.Domain, domainStatus(d), formatTimePtr(d.VerifiedAt), d.ID})
			}
			p.Table([]string{"DOMAIN", "STATUS", "VERIFIED", "ID"}, rows)
			return nil
		},
	}
}

func newDomainShowCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "show <domain>",
		Short: "Show one domain, by name or id",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			d, err := resolveDomain(cmd.Context(), c, args[0])
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(d)
			}
			p.Fields(
				"domain:", d.Domain,
				"id:", d.ID,
				"status:", d.Status,
				"verified:", formatTimePtr(d.VerifiedAt),
				"added:", formatTime(d.CreatedAt),
			)
			g.printDomainNextStep(d)
			return nil
		},
	}
}

func newDomainVerifyCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "verify <domain>",
		Short: "Check the domain's TXT record and mark it verified",
		Long: "Check the verification TXT record and mark the domain verified.\n\n" +
			"Exit code 8 means the record was not found — DNS may not have propagated yet, so " +
			"retrying later is reasonable. Exit code 7 means the lookup itself failed.\n\n" +
			"Keep the record published after the domain is verified. If another account claims " +
			"the domain and proves its own record while yours is missing, a contest opens: mail " +
			"for the domain is held, and the domain passes to that account unless your record is " +
			"back before the contest ends. Exit code 11 is the other side of that: your record " +
			"was found, another account holds the domain and its record is missing. Keep yours " +
			"published and verify again after the time in the message.",
		Args: usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			d, err := resolveDomain(cmd.Context(), c, args[0])
			if err != nil {
				return err
			}
			verified, err := c.VerifyDomain(cmd.Context(), d.ID)
			if err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.JSON(verified)
			}
			p.Fields("domain:", verified.Domain, "status:", domainStatus(verified))
			if verified.TXTMissingSince != nil {
				// The holder verifying with its record gone: say so, with
				// the record, instead of the reminder to keep it.
				g.warnAboutTheRecord(verified)
				g.printTXTRecord(verified)
			} else {
				p.Notef("Keep the TXT record published: it is what shows the domain is still yours " +
					"if another account ever claims it.")
			}
			// Ownership is proven; the MX is now the only thing standing
			// between this domain and working mail.
			g.printMXRecord(verified)
			return nil
		},
	}
}

func newDomainRmCmd(g *globals) *cobra.Command {
	var force bool
	rm := &cobra.Command{
		Use:     "rm <domain>",
		Aliases: []string{"remove", "delete"},
		Short:   "Remove a domain and every address on it",
		Args:    usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := g.client()
			if err != nil {
				return err
			}
			d, err := resolveDomain(cmd.Context(), c, args[0])
			if err != nil {
				return err
			}
			if err := g.confirm(fmt.Sprintf("remove %s and stop mail for every address on it", d.Domain), force); err != nil {
				return err
			}
			if err := c.DeleteDomain(cmd.Context(), d.ID); err != nil {
				return err
			}

			p := g.printer()
			if p.json {
				return p.OK()
			}
			p.Notef("Removed %s.", d.Domain)
			return nil
		},
	}
	rm.Flags().BoolVar(&force, "force", false, "do not ask for confirmation")
	return rm
}
