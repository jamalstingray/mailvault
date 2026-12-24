package verify

import (
	"context"
	"net"
)

// Resolver is the single DNS interface every check shares. It is deliberately
// the same shape as blitiri.com.ar/go/spf's DNSResolver, which is itself
// compatible with *net.Resolver — so production passes a *net.Resolver
// directly and tests pass one fake that serves all four checks.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupAddr(ctx context.Context, addr string) (names []string, err error)
}

// var _ Resolver = (*net.Resolver)(nil) pins the claim that *net.Resolver
// satisfies Resolver with no adapter. If a future Go release changes
// *net.Resolver's method set and this line stops compiling, that is the
// correct way to find out — the whole design (passing a *net.Resolver
// straight through in production) needs revisiting, not a workaround here.
var _ Resolver = (*net.Resolver)(nil)
