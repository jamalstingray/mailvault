// Package egress builds the HTTP client MailVault uses to reach
// customer-supplied URLs, and refuses to reach anything it should not.
//
// The important part is not CheckURL. A check that resolves a hostname,
// approves the address, and then hands the URL to an http.Transport that
// resolves it again is a DNS-rebinding hole: the name can answer differently
// the second time. The defence is the Control hook on the dialer, which runs
// against the address the socket is actually connecting to, on every attempt.
// CheckURL exists so that an operator typing a bad URL gets told immediately
// instead of at the first message.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"
)

var (
	// ErrResolution means DNS could not supply an address to check.
	ErrResolution = errors.New("egress: host resolution failed")

	// ErrScheme: not https (or not http when AllowInsecure).
	ErrScheme = errors.New("egress: url scheme is not permitted")
	// ErrBlockedAddress: the host resolves to, or the dial targets, an
	// address this server must never reach.
	ErrBlockedAddress = errors.New("egress: address is not permitted")
	// ErrRedirect: the response was a redirect, which is never followed.
	ErrRedirect = errors.New("egress: redirects are not followed")
)

// Config configures a Guard.
type Config struct {
	// DenyCIDRs are blocked in addition to the built-in predicates. The
	// defaults an operator should keep are carrier-grade NAT (100.64.0.0/10)
	// and IPv6 unique-local (fc00::/7): net's own predicates cover neither,
	// and both routinely front internal infrastructure.
	DenyCIDRs []string
	// AllowInsecure permits http:// endpoints. Development only.
	AllowInsecure bool
	// AllowPrivate disables the address screening entirely. It exists so
	// tests can reach an httptest.Server on 127.0.0.1 without the production
	// path carrying a test-mode branch, which is how the legacy client ended
	// up with one. Turning it on in production removes the SSRF defence.
	AllowPrivate bool
	// Timeout bounds one request end to end. Zero means 10s.
	Timeout time.Duration
}

// Guard screens URLs and hands out a client that screens every dial.
type Guard struct {
	cfg  Config
	deny []*net.IPNet
	c    *http.Client
}

// New validates cfg and builds the guarded client.
func New(cfg Config) (*Guard, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	g := &Guard{cfg: cfg}
	for _, raw := range cfg.DenyCIDRs {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("egress: deny cidr %q: %w", raw, err)
		}
		g.deny = append(g.deny, n)
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	dialer.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: unparseable dial address %q", ErrBlockedAddress, address)
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return fmt.Errorf("%w: unparseable dial address %q", ErrBlockedAddress, address)
		}
		return g.checkIP(ip)
	}

	g.c = &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: cfg.Timeout,
			// Connections are not reused across endpoints: a pooled
			// connection was screened when it was dialled, not now.
			DisableKeepAlives: true,
			Proxy:             nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirect },
	}
	return g, nil
}

// Client is the screened HTTP client. Every dial it makes passes checkIP.
func (g *Guard) Client() *http.Client { return g.c }

// checkIP is the single decision point. Both CheckURL and the dialer's
// Control hook go through it, so there is exactly one definition of
// "address we must never reach".
func (g *Guard) checkIP(ip net.IP) error {
	if g.cfg.AllowPrivate {
		return nil
	}
	switch {
	case ip.IsLoopback(),
		ip.IsPrivate(),
		ip.IsLinkLocalUnicast(),
		ip.IsLinkLocalMulticast(),
		ip.IsInterfaceLocalMulticast(),
		ip.IsMulticast(),
		ip.IsUnspecified(),
		// Anything net has no named predicate for: !IsGlobalUnicast adds
		// the IPv4 broadcast address, and isReservedV4 the reserved ranges
		// below. Listed last so the specific predicates above still carry
		// the explanation for the common cases.
		!ip.IsGlobalUnicast(),
		isReservedV4(ip):
		return fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
	}
	for _, n := range g.deny {
		if n.Contains(ip) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
		}
	}
	return nil
}

// isReservedV4 reports whether ip is in IPv4 space that is reserved rather
// than routable, and that none of net's own predicates covers.
//
// net.IP.IsUnspecified matches only the exact address 0.0.0.0, and
// IsGlobalUnicast (see its source) excludes nothing but the broadcast
// address, the unspecified address, loopback, multicast and link-local — so
// without this, 0.1.2.3, 240.0.0.1 and 192.0.0.8 all passed the screen.
// None of the three is an address a customer endpoint can legitimately live
// on, and each is a route to somewhere unintended on some stack, so the
// class is closed here rather than left to an operator's DenyCIDRs.
func isReservedV4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	switch {
	case v4[0] == 0:
		return true // 0.0.0.0/8, "this network" (RFC 1122 §3.2.1.3)
	case v4[0]&0xf0 == 0xf0:
		return true // 240.0.0.0/4, reserved (RFC 1112 §4), broadcast included
	case v4[0] == 192 && v4[1] == 0 && v4[2] == 0:
		return true // 192.0.0.0/24, IETF protocol assignments (RFC 6890)
	}
	return false
}

// CheckURL validates a URL's scheme and every address its host resolves to.
// It is advisory: passing it does not authorise a connection, because DNS
// can change between here and the dial. The dialer is what authorises.
func (g *Guard) CheckURL(ctx context.Context, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress: invalid url: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !g.cfg.AllowInsecure {
			return fmt.Errorf("%w: %q (https is required)", ErrScheme, u.Scheme)
		}
	default:
		return fmt.Errorf("%w: %q (https is required)", ErrScheme, u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("egress: url has no host")
	}

	// A literal IP needs no resolver, and must not get one: LookupIPAddr on
	// a literal is a needless round trip that can also fail offline.
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		return g.checkIP(ip)
	}

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	if err != nil {
		return fmt.Errorf("%w for %q: %w", ErrResolution, u.Hostname(), err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("%w: %q resolves to nothing", ErrResolution, u.Hostname())
	}
	// Every address, not the first: a name that answers with one public and
	// one private address must be refused outright.
	for _, a := range addrs {
		if err := g.checkIP(a.IP); err != nil {
			return err
		}
	}
	return nil
}
