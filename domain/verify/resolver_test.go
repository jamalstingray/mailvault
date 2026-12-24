package verify

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeResolver is the DNS test double shared by every check's tests in this
// package. Tasks 4-7 each add their own *_test.go file under package verify
// (not verify_test) precisely so they can see this unexported type without
// four near-identical fakes drifting apart.
//
// It answers from canned maps keyed by query name — the same keys a real
// *net.Resolver would be asked, including the trailing dot a DNS-qualified
// name normally carries — and reports three distinct failure shapes as
// *net.DNSError, matching what production code gets from *net.Resolver:
//
//   - an unknown name is a definitive negative answer: IsNotFound is set.
//   - a name listed in tempFail is a transient failure: Temporary() is true.
//   - a name listed in refused is a resolver-level refusal (REFUSED, NOTIMP,
//     FORMERR): neither IsNotFound nor Temporary is set — the shape a real
//     *net.DNSError takes for these RCODEs, which is why Task 6's DMARC/DKIM
//     DNS-failure classification (wrapDNSErr) has to recognise it explicitly
//     rather than relying on Temporary() alone.
//
// That distinction is the whole point (see plan-context.md and the task
// brief): several later properties require telling "this domain published
// no SPF record" apart from "the resolver could not be reached", because
// treating a DNS outage as a forgery would turn an infrastructure problem
// into a false spam verdict.
type fakeResolver struct {
	txt    map[string][]string
	mx     map[string][]*net.MX
	ipAddr map[string][]net.IPAddr
	addr   map[string][]string

	// tempFail names query names that must fail with a temporary DNS error,
	// regardless of which Lookup* method asks for them. Keying by name
	// rather than by (name, record type) lets one fixture line simulate
	// "the authoritative server for this name is down" without the test
	// having to know or care which record type the check under test happens
	// to query.
	tempFail map[string]bool

	// refused names query names that must fail with a resolver-refusal DNS
	// error — REFUSED/NOTIMP/FORMERR-shaped, distinct from tempFail's
	// Temporary()-flagged shape. Go only sets *net.DNSError's temporary flag
	// for SERVFAIL, so a real recursor's REFUSED answer (rate limiting,
	// ACLs, a firewalled zone — all routine in production) arrives with
	// neither IsNotFound nor Temporary set. This fixture exists to prove a
	// check treats that as a DNS problem anyway, not a permanent one.
	refused map[string]bool

	// calls counts every Lookup* invocation, across all four methods, so a
	// test can assert a DNS-lookup budget was respected (e.g. Task 4's SPF
	// 10-lookup limit, Task 5's MaxDKIMSignatures cap). It is an
	// atomic.Int64 rather than a plain int guarded by a mutex because SPF
	// and DNSBL checks may issue lookups concurrently.
	calls atomic.Int64
}

// var _ Resolver = (*fakeResolver)(nil) pins the fake to the same contract
// production passes a *net.Resolver through: if a later task changes the
// fake's method set out of step with Resolver, this fails to compile instead
// of failing four tasks' tests with a confusing error.
var _ Resolver = (*fakeResolver)(nil)

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.calls.Add(1)
	if f.tempFail[name] {
		return nil, tempDNSError(name)
	}
	if f.refused[name] {
		return nil, refusedDNSError(name)
	}
	recs, ok := f.txt[name]
	if !ok {
		return nil, notFoundDNSError(name)
	}
	return recs, nil
}

func (f *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	f.calls.Add(1)
	if f.tempFail[name] {
		return nil, tempDNSError(name)
	}
	if f.refused[name] {
		return nil, refusedDNSError(name)
	}
	recs, ok := f.mx[name]
	if !ok {
		return nil, notFoundDNSError(name)
	}
	return recs, nil
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.calls.Add(1)
	if f.tempFail[host] {
		return nil, tempDNSError(host)
	}
	if f.refused[host] {
		return nil, refusedDNSError(host)
	}
	recs, ok := f.ipAddr[host]
	if !ok {
		return nil, notFoundDNSError(host)
	}
	return recs, nil
}

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.calls.Add(1)
	if f.tempFail[addr] {
		return nil, tempDNSError(addr)
	}
	if f.refused[addr] {
		return nil, refusedDNSError(addr)
	}
	recs, ok := f.addr[addr]
	if !ok {
		return nil, notFoundDNSError(addr)
	}
	return recs, nil
}

// notFoundDNSError reports a definitive negative answer: the query name has
// no record of the requested type. This is the same shape *net.Resolver
// returns for a real NXDOMAIN, so a check under test cannot tell the fake
// apart from the real thing by the error's type or its IsNotFound field.
func notFoundDNSError(name string) *net.DNSError {
	return &net.DNSError{
		Err:        "no such host",
		Name:       name,
		IsNotFound: true,
	}
}

// tempDNSError reports a transient failure — the resolver is unreachable, or
// the authoritative server timed out — as opposed to notFoundDNSError's
// definitive negative answer. IsTemporary is set (net.DNSError.Temporary()
// reports true) and IsNotFound is left false, so the two failure shapes are
// never ambiguous to a caller that checks the right field.
func tempDNSError(name string) *net.DNSError {
	return &net.DNSError{
		Err:         "simulated temporary failure",
		Name:        name,
		IsTemporary: true,
	}
}

// refusedDNSError reports a resolver-level refusal — the shape Go's DNS
// client produces for REFUSED, NOTIMP, and FORMERR RCODEs: unlike
// tempDNSError, neither IsTemporary nor IsNotFound is set, because Go only
// flags SERVFAIL as temporary and a refusal is not a negative answer either
// — the resolver declined to answer at all. A check that classifies DNS
// failures only by IsNotFound (no record) versus Temporary() (SERVFAIL/
// timeout) will misclassify this as a permanent failure of whatever it was
// trying to verify, rather than as the DNS problem it actually is.
func refusedDNSError(name string) *net.DNSError {
	return &net.DNSError{
		Err:  "server misbehaving",
		Name: name,
	}
}

// TestNetResolverSatisfiesResolverInterface is the smoke test for property 2,
// alongside the compile-time assertion in resolver.go. It only assigns and
// asserts the concrete type back out — never calls a method — because this
// package's tests must never touch the network.
func TestNetResolverSatisfiesResolverInterface(t *testing.T) {
	nr := &net.Resolver{}
	var r Resolver = nr
	if _, ok := r.(*net.Resolver); !ok {
		t.Fatalf("Resolver holds a %T, want *net.Resolver", r)
	}
}

// TestFakeResolverReturnsCannedAnswers exercises property 3's first
// behaviour — a canned answer keyed by query name — for all four Lookup*
// methods, checking the actual returned records rather than just the
// absence of an error.
func TestFakeResolverReturnsCannedAnswers(t *testing.T) {
	f := &fakeResolver{
		txt:    map[string][]string{"example.com.": {"v=spf1 -all"}},
		mx:     map[string][]*net.MX{"example.com.": {{Host: "mail.example.com.", Pref: 10}}},
		ipAddr: map[string][]net.IPAddr{"example.com.": {{IP: net.ParseIP("192.0.2.1")}}},
		addr:   map[string][]string{"1.2.3.4": {"example.com."}},
	}
	ctx := context.Background()

	txt, err := f.LookupTXT(ctx, "example.com.")
	if err != nil || len(txt) != 1 || txt[0] != "v=spf1 -all" {
		t.Fatalf("LookupTXT = %v, %v, want [\"v=spf1 -all\"], nil", txt, err)
	}

	mx, err := f.LookupMX(ctx, "example.com.")
	if err != nil || len(mx) != 1 || mx[0].Host != "mail.example.com." {
		t.Fatalf("LookupMX = %v, %v, want one MX for mail.example.com.", mx, err)
	}

	ip, err := f.LookupIPAddr(ctx, "example.com.")
	if err != nil || len(ip) != 1 || !ip[0].IP.Equal(net.ParseIP("192.0.2.1")) {
		t.Fatalf("LookupIPAddr = %v, %v, want one address 192.0.2.1", ip, err)
	}

	names, err := f.LookupAddr(ctx, "1.2.3.4")
	if err != nil || len(names) != 1 || names[0] != "example.com." {
		t.Fatalf("LookupAddr = %v, %v, want [\"example.com.\"]", names, err)
	}
}

// TestFakeResolverUnknownNameIsNotFound exercises property 3's second
// behaviour, for all four Lookup* methods: a name absent from the canned
// map fails with a *net.DNSError carrying IsNotFound, never a generic error
// a caller would have to string-match to interpret.
func TestFakeResolverUnknownNameIsNotFound(t *testing.T) {
	f := &fakeResolver{}
	ctx := context.Background()

	cases := []struct {
		name string
		call func() error
	}{
		{"TXT", func() error { _, err := f.LookupTXT(ctx, "unknown.invalid."); return err }},
		{"MX", func() error { _, err := f.LookupMX(ctx, "unknown.invalid."); return err }},
		{"IPAddr", func() error { _, err := f.LookupIPAddr(ctx, "unknown.invalid."); return err }},
		{"Addr", func() error { _, err := f.LookupAddr(ctx, "9.9.9.9"); return err }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) {
				t.Fatalf("got %T (%v), want *net.DNSError", err, err)
			}
			if !dnsErr.IsNotFound {
				t.Fatalf("IsNotFound = false, want true: %+v", dnsErr)
			}
			if dnsErr.Temporary() {
				t.Fatalf("a not-found answer must not also report Temporary(): %+v", dnsErr)
			}
		})
	}
}

// TestFakeResolverTempFailNameIsTemporary exercises property 3's third
// behaviour: a name listed in tempFail fails with a temporary error — the
// signal that keeps a resolver outage from being mistaken for "no record" —
// regardless of which Lookup* method is asked, and regardless of whether a
// canned answer also happens to exist for that name (a fixture may want to
// simulate a lookup that used to work and started failing).
func TestFakeResolverTempFailNameIsTemporary(t *testing.T) {
	f := &fakeResolver{
		txt:      map[string][]string{"broken.example.": {"this must not be returned"}},
		tempFail: map[string]bool{"broken.example.": true},
	}
	ctx := context.Background()

	cases := []struct {
		name string
		call func() error
	}{
		{"TXT", func() error { _, err := f.LookupTXT(ctx, "broken.example."); return err }},
		{"MX", func() error { _, err := f.LookupMX(ctx, "broken.example."); return err }},
		{"IPAddr", func() error { _, err := f.LookupIPAddr(ctx, "broken.example."); return err }},
		{"Addr", func() error { _, err := f.LookupAddr(ctx, "broken.example."); return err }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) {
				t.Fatalf("got %T (%v), want *net.DNSError", err, err)
			}
			if !dnsErr.Temporary() {
				t.Fatalf("Temporary() = false, want true: %+v", dnsErr)
			}
			if dnsErr.IsNotFound {
				t.Fatalf("a temporary failure must not also report IsNotFound: %+v", dnsErr)
			}
		})
	}
}

// TestFakeResolverCountsCalls pins the call counter that Task 4 (SPF's
// lookup-budget property) and Task 5 (DKIM's MaxDKIMSignatures property)
// both assert against.
func TestFakeResolverCountsCalls(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{"a.": {"x"}}}
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if _, err := f.LookupTXT(ctx, "a."); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if _, err := f.LookupMX(ctx, "unknown."); err == nil {
		t.Fatal("expected an error for an unknown name")
	}

	if got := f.calls.Load(); got != 4 {
		t.Fatalf("calls = %d, want 4 (failed lookups count too)", got)
	}
}

// TestFakeResolverCallCountIsRaceSafe exercises the fake under concurrent
// use with go test -race: SPF and DNSBL checks may issue lookups from
// multiple goroutines, and a fake that data-races on its own call counter
// would make every later task's -race run flaky for a reason that has
// nothing to do with the code under test.
func TestFakeResolverCallCountIsRaceSafe(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{"a.": {"x"}}}
	ctx := context.Background()

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_, _ = f.LookupTXT(ctx, "a.")
		}()
	}
	wg.Wait()

	if got := f.calls.Load(); got != n {
		t.Fatalf("calls = %d, want %d", got, n)
	}
}
