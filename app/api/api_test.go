package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/account"
	"github.com/mailvault/mailvault/domain/endpoint"
	"github.com/mailvault/mailvault/domain/forward"
	"github.com/mailvault/mailvault/domain/routing"
	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// parseAgeRecipient is the real age parser, which every endpoint use case in
// these tests is built with, exactly as the daemon builds its own. This
// package's endpoint tests need real validation to be meaningful: a fake
// that accepted every recipient behind handlers that accepted every
// recipient would make TestEndpoints_RejectBadInput vacuous.
func parseAgeRecipient(s string) error {
	_, err := agecrypt.ParseRecipient(s)
	return err
}

// testEndpointRecipient is a valid age X25519 recipient, used wherever a
// test needs an endpoint with encryption on.
const testEndpointRecipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

// testTime is the single timestamp every fake stamps on the rows it makes,
// so a test can assert on a rendered time without freezing the clock.
var testTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// --- fakes ------------------------------------------------------------------

// fakeAccounts is a map-backed Accounts. It mints keys whose plaintext is
// derived from the key id so a test can map a token back to the id it should
// see in TouchKey without reaching into the map.
type fakeAccounts struct {
	mu      sync.Mutex
	seq     int
	users   map[string]account.User
	keys    map[string]account.APIKey
	tokens  map[string]string // plaintext key -> key id
	touched []string

	registerErr  error
	createKeyErr error
	listKeysErr  error
	panicOnCall  bool
}

func newFakeAccounts() *fakeAccounts {
	return &fakeAccounts{
		users:  map[string]account.User{},
		keys:   map[string]account.APIKey{},
		tokens: map[string]string{},
	}
}

// next returns the next id with the given prefix. Callers hold f.mu.
func (f *fakeAccounts) next(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s-%d", prefix, f.seq)
}

// mint creates a key and its plaintext. Callers hold f.mu.
func (f *fakeAccounts) mint(userID, name string) (account.APIKey, string) {
	k := account.APIKey{ID: f.next("key"), UserID: userID, Name: name, CreatedAt: testTime}
	plaintext := account.KeyPrefix + k.ID
	f.keys[k.ID] = k
	f.tokens[plaintext] = k.ID
	return k, plaintext
}

// setRegisterErr makes the next Register fail with err. It takes the lock so
// the race detector stays quiet about tests that flip it between requests.
func (f *fakeAccounts) setRegisterErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registerErr = err
}

func (f *fakeAccounts) setPanic() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.panicOnCall = true
}

func (f *fakeAccounts) Register(_ context.Context, email string) (account.User, string, error) {
	f.mu.Lock()
	if f.panicOnCall {
		f.mu.Unlock()
		panic("fakeAccounts: boom")
	}
	defer f.mu.Unlock()
	if f.registerErr != nil {
		return account.User{}, "", f.registerErr
	}
	u := account.User{ID: f.next("user"), Email: strings.ToLower(email), CreatedAt: testTime}
	f.users[u.ID] = u
	_, plaintext := f.mint(u.ID, "default")
	return u, plaintext, nil
}

func (f *fakeAccounts) Authenticate(_ context.Context, key string) (account.User, account.APIKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.tokens[key]
	if !ok {
		return account.User{}, account.APIKey{}, account.ErrUnauthorized
	}
	k := f.keys[id]
	if k.RevokedAt != nil {
		return account.User{}, account.APIKey{}, account.ErrUnauthorized
	}
	return f.users[k.UserID], k, nil
}

func (f *fakeAccounts) TouchKey(_ context.Context, keyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touched = append(f.touched, keyID)
	return nil
}

func (f *fakeAccounts) CreateKey(_ context.Context, userID, name string) (account.APIKey, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createKeyErr != nil {
		return account.APIKey{}, "", f.createKeyErr
	}
	k, plaintext := f.mint(userID, name)
	return k, plaintext, nil
}

func (f *fakeAccounts) ListKeys(_ context.Context, userID string) ([]account.APIKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listKeysErr != nil {
		return nil, f.listKeysErr
	}
	out := []account.APIKey{}
	for _, k := range f.keys {
		if k.UserID == userID && k.RevokedAt == nil {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeAccounts) RevokeKey(_ context.Context, userID, keyID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[keyID]
	if !ok || k.UserID != userID || k.RevokedAt != nil {
		return account.ErrKeyNotFound
	}
	now := testTime
	k.RevokedAt = &now
	f.keys[keyID] = k
	return nil
}

// keyIDFor maps a plaintext token back to its key id.
func (f *fakeAccounts) keyIDFor(token string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokens[token]
}

func (f *fakeAccounts) touchedKeys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.touched...)
}

// fakeRouting is a map-backed Routing with per-method error overrides.
type fakeRouting struct {
	mu        sync.Mutex
	seq       int
	domains   map[string]routing.Domain
	addresses map[string]routing.Address

	addDomainErr  error
	verifyErr     error
	addAddressErr error
	updateErr     error

	listAddrCalled bool
	listAddrQuery  routing.AddressQuery

	// inboxID is the pointer the last AddAddress or UpdateAddress was given.
	inboxID *string
}

func (f *fakeRouting) setVerifyErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifyErr = err
}

func (f *fakeRouting) setAddAddressErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addAddressErr = err
}

func newFakeRouting() *fakeRouting {
	return &fakeRouting{
		domains:   map[string]routing.Domain{},
		addresses: map[string]routing.Address{},
	}
}

func (f *fakeRouting) next(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s-%d", prefix, f.seq)
}

func (f *fakeRouting) AddDomain(_ context.Context, userID, name string) (routing.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addDomainErr != nil {
		return routing.Domain{}, f.addDomainErr
	}
	d := routing.Domain{
		ID:     f.next("dom"),
		UserID: userID,
		Name:   strings.ToLower(name),
		Status: routing.StatusPending,
		// A fixed token keeps the DNS instructions assertable.
		VerificationToken: "tok0123456789",
		CreatedAt:         testTime,
		UpdatedAt:         testTime,
	}
	f.domains[d.ID] = d
	return d, nil
}

func (f *fakeRouting) ListDomains(_ context.Context, userID string) ([]routing.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []routing.Domain{}
	for _, d := range f.domains {
		if d.UserID == userID {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeRouting) GetDomain(_ context.Context, userID, id string) (routing.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.domains[id]
	if !ok || d.UserID != userID {
		return routing.Domain{}, routing.ErrNotFound
	}
	return d, nil
}

func (f *fakeRouting) DeleteDomain(_ context.Context, userID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.domains[id]
	if !ok || d.UserID != userID {
		return routing.ErrNotFound
	}
	delete(f.domains, id)
	return nil
}

func (f *fakeRouting) VerifyDomain(_ context.Context, userID, id string) (routing.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.verifyErr != nil {
		return routing.Domain{}, f.verifyErr
	}
	d, ok := f.domains[id]
	if !ok || d.UserID != userID {
		return routing.Domain{}, routing.ErrNotFound
	}
	now := testTime
	d.Status = routing.StatusVerified
	d.VerifiedAt = &now
	f.domains[id] = d
	return d, nil
}

func (f *fakeRouting) AddAddress(_ context.Context, userID, domainID string, localPart *string, destinations, endpointIDs []string, inboxID *string) (routing.Address, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addAddressErr != nil {
		return routing.Address{}, f.addAddressErr
	}
	f.inboxID = inboxID
	d, ok := f.domains[domainID]
	if !ok || d.UserID != userID {
		return routing.Address{}, routing.ErrNotFound
	}
	a := routing.Address{
		ID:           f.next("addr"),
		DomainID:     domainID,
		Domain:       d.Name,
		LocalPart:    localPart,
		Destinations: destinations,
		EndpointIDs:  endpointIDs,
		InboxID:      inboxID,
		Enabled:      true,
		Version:      1,
		CreatedAt:    testTime,
		UpdatedAt:    testTime,
	}
	f.addresses[a.ID] = a
	return a, nil
}

// ListAddresses keeps the listing order and the paging of the real
// repository, and the domain filter. The other filters are only recorded:
// what they select is the repository's to get right, and its tests'.
func (f *fakeRouting) ListAddresses(_ context.Context, userID string, q routing.AddressQuery) ([]routing.Address, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listAddrCalled = true
	f.listAddrQuery = q
	before := func(a, b routing.AddressPosition) bool {
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return a.ID < b.ID
	}
	out := []routing.Address{}
	for _, a := range f.addresses {
		if d, ok := f.domains[a.DomainID]; !ok || d.UserID != userID {
			continue
		}
		if q.DomainID != nil && a.DomainID != *q.DomainID {
			continue
		}
		if q.After != nil && !before(*q.After, a.Position()) {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return before(out[i].Position(), out[j].Position()) })
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}

func (f *fakeRouting) GetAddress(_ context.Context, userID, id string) (routing.Address, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.addresses[id]
	if !ok {
		return routing.Address{}, routing.ErrNotFound
	}
	if d, ok := f.domains[a.DomainID]; !ok || d.UserID != userID {
		return routing.Address{}, routing.ErrNotFound
	}
	return a, nil
}

func (f *fakeRouting) UpdateAddress(_ context.Context, userID, id string, destinations, endpointIDs []string, inboxID *string, enabled bool, ifVersion int64) (routing.Address, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateErr != nil {
		return routing.Address{}, f.updateErr
	}
	a, ok := f.addresses[id]
	if !ok {
		return routing.Address{}, routing.ErrNotFound
	}
	if d, ok := f.domains[a.DomainID]; !ok || d.UserID != userID {
		return routing.Address{}, routing.ErrNotFound
	}
	if ifVersion != 0 && ifVersion != a.Version {
		return routing.Address{}, routing.ErrVersionMismatch
	}
	a.Version++
	a.Destinations = destinations
	a.EndpointIDs = endpointIDs
	a.InboxID = inboxID
	f.inboxID = inboxID
	a.Enabled = enabled
	a.UpdatedAt = testTime
	f.addresses[id] = a
	return a, nil
}

func (f *fakeRouting) DeleteAddress(_ context.Context, userID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.addresses[id]
	if !ok {
		return routing.ErrNotFound
	}
	if d, ok := f.domains[a.DomainID]; !ok || d.UserID != userID {
		return routing.ErrNotFound
	}
	delete(f.addresses, id)
	return nil
}

func (f *fakeRouting) listArgs() (called bool, domainID *string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listAddrCalled, f.listAddrQuery.DomainID
}

// listQuery is the query the last ListAddresses was given.
func (f *fakeRouting) listQuery() routing.AddressQuery {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listAddrQuery
}

// seedAddresses puts n aliases on domainID, s0000 onwards, all created at
// the same instant and each forwarding to destinations.
func (f *fakeRouting) seedAddresses(domainID string, n int, destinations []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range n {
		f.seq++
		lp := fmt.Sprintf("s%04d", i)
		a := routing.Address{
			ID:           fmt.Sprintf("00000000-0000-4000-8000-%012d", f.seq),
			DomainID:     domainID,
			Domain:       f.domains[domainID].Name,
			LocalPart:    &lp,
			Destinations: destinations,
			Enabled:      true,
			Version:      1,
			CreatedAt:    testTime,
			UpdatedAt:    testTime,
		}
		f.addresses[a.ID] = a
	}
}

// fakeResolver is a map-backed forward.Repository. It is keyed exactly the
// way forward.UseCase.Resolve and the internal resolve handler both key it:
// "localPart@domain", already normalised — TestInternalResolve_
// NormalisesAndValidates is what proves the handler normalises before this
// map ever sees a lookup. A key with no entry behaves like an unknown
// recipient (forward.ErrRecipientNotFound), matching the real repository's
// "no route" outcome rather than panicking on a test's missing setup.
type fakeResolver struct {
	mu     sync.Mutex
	routes map[string]any // forward.Route on success, error on failure
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{routes: map[string]any{}}
}

// set registers the outcome ResolveRecipient should produce for
// "localPart@domain": pass a forward.Route for success or an error
// (typically one of the three forward sentinels) for failure.
func (f *fakeResolver) set(localPart, domain string, outcome any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[localPart+"@"+domain] = outcome
}

func (f *fakeResolver) ResolveRecipient(_ context.Context, domain, localPart string) (forward.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch v := f.routes[localPart+"@"+domain].(type) {
	case forward.Route:
		return v, nil
	case error:
		return forward.Route{}, v
	default:
		return forward.Route{}, forward.ErrRecipientNotFound
	}
}

// healthCall is one recorded RecordOutcome invocation, captured so a test
// can assert on exactly what the handler forwarded.
type healthCall struct {
	EndpointID string
	OK         bool
	Reason     string
	At         time.Time
}

// fakeHealthRecorder is a slice-backed EndpointHealthRecorder, mirroring
// fakeResolver's shape: every call is captured, and setErr lets a test force
// the next call (and every call after it) to fail, the same way
// fakeRouting's per-method error fields do.
type fakeHealthRecorder struct {
	mu    sync.Mutex
	calls []healthCall
	err   error
}

func newFakeHealthRecorder() *fakeHealthRecorder {
	return &fakeHealthRecorder{}
}

func (f *fakeHealthRecorder) RecordOutcome(_ context.Context, endpointID string, ok bool, reason string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.calls = append(f.calls, healthCall{EndpointID: endpointID, OK: ok, Reason: reason, At: at})
	return nil
}

func (f *fakeHealthRecorder) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// callsFor returns every recorded call for endpointID, in call order.
func (f *fakeHealthRecorder) callsFor(endpointID string) []healthCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []healthCall
	for _, c := range f.calls {
		if c.EndpointID == endpointID {
			out = append(out, c)
		}
	}
	return out
}

// count returns how many calls have been recorded in total, so a test can
// assert that a rejected request never reached RecordOutcome at all.
func (f *fakeHealthRecorder) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// fakeEndpointRepo is a minimal, map-backed endpoint.Repository. It exists so
// this package's tests can wire the REAL endpoint.UseCase (see newEndpoints
// below) rather than hand-rolling a second implementation of its validation
// rules — a Store that validated nothing behind handlers that validated
// nothing would make TestEndpoints_RejectBadInput vacuous. Mirrors
// domain/endpoint/usecase_test.go's own fakeRepo.
type fakeEndpointRepo struct {
	mu    sync.Mutex
	seq   int
	items map[string]endpoint.Endpoint
}

func newFakeEndpointRepo() *fakeEndpointRepo {
	return &fakeEndpointRepo{items: map[string]endpoint.Endpoint{}}
}

func (f *fakeEndpointRepo) Create(_ context.Context, e endpoint.Endpoint) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.items {
		if x.UserID == e.UserID && x.Name == e.Name {
			return endpoint.Endpoint{}, endpoint.ErrNameTaken
		}
	}
	f.seq++
	e.ID = fmt.Sprintf("ep-%d", f.seq)
	e.Version = 1
	e.CreatedAt, e.UpdatedAt = testTime, testTime
	f.items[e.ID] = e
	return e, nil
}

func (f *fakeEndpointRepo) List(_ context.Context, userID string) ([]endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []endpoint.Endpoint{}
	for _, e := range f.items {
		if e.UserID == userID {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeEndpointRepo) Get(_ context.Context, userID, id string) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok || e.UserID != userID {
		return endpoint.Endpoint{}, endpoint.ErrNotFound
	}
	return e, nil
}

func (f *fakeEndpointRepo) GetByName(_ context.Context, userID, name string) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.items {
		if e.UserID == userID && e.Name == name {
			return e, nil
		}
	}
	return endpoint.Endpoint{}, endpoint.ErrNotFound
}

func (f *fakeEndpointRepo) Update(_ context.Context, userID, id string, in endpoint.Change) (endpoint.Endpoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok || e.UserID != userID {
		return endpoint.Endpoint{}, endpoint.ErrNotFound
	}
	if in.IfVersion != 0 && in.IfVersion != e.Version {
		return endpoint.Endpoint{}, endpoint.ErrVersionMismatch
	}
	if e.URL != in.URL {
		e.State, e.VerifyToken, e.VerifiedAt = endpoint.StatePending, in.Token, nil
	}
	e.URL, e.AgeRecipient, e.Encrypt, e.Format = in.URL, in.AgeRecipient, in.Encrypt, in.Format
	e.Version++
	e.UpdatedAt = testTime
	f.items[id] = e
	return e, nil
}

func (f *fakeEndpointRepo) Delete(_ context.Context, userID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok || e.UserID != userID {
		return endpoint.ErrNotFound
	}
	delete(f.items, id)
	return nil
}

func (f *fakeEndpointRepo) MarkVerified(_ context.Context, id, url, token string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.items[id]
	if !ok {
		return endpoint.ErrNotFound
	}
	if e.URL != url || e.VerifyToken != token {
		return endpoint.ErrVerificationStale
	}
	e.State, e.VerifiedAt = endpoint.StateVerified, &at
	f.items[id] = e
	return nil
}

func (f *fakeEndpointRepo) RecordOutcome(_ context.Context, id string, ok bool, reason string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, found := f.items[id]
	if !found {
		return endpoint.ErrNotFound
	}
	if ok {
		e.ConsecutiveFailures, e.LastError, e.LastSuccessAt = 0, "", &at
	} else {
		e.ConsecutiveFailures++
		e.LastError, e.LastFailureAt = reason, &at
	}
	f.items[id] = e
	return nil
}

// fakeEndpointChallenger always succeeds: this package tests the HTTP layer,
// not the verification handshake, which domain/endpoint already tests on
// its own.
type fakeEndpointChallenger struct{}

func (fakeEndpointChallenger) Challenge(context.Context, string, string, string) error { return nil }

// fakeEndpointURLChecker always passes, for the same reason — and so a test
// URL like "https://h.test/m" never depends on real DNS.
type fakeEndpointURLChecker struct{}

func (fakeEndpointURLChecker) CheckURL(context.Context, string) error { return nil }

// newEndpoints builds the real endpoint.UseCase around a fresh in-memory
// repo, so TestEndpoints_RejectBadInput exercises the actual validation
// rules rather than a second copy of them.
func newEndpoints() EndpointService {
	return endpoint.New(newFakeEndpointRepo(), fakeEndpointChallenger{}, fakeEndpointURLChecker{}, parseAgeRecipient, testLogger())
}

// --- harness ----------------------------------------------------------------

type testServer struct {
	*httptest.Server
	accounts *fakeAccounts
	routing  *fakeRouting
	resolver *fakeResolver
	health   *fakeHealthRecorder
}

// newTestServer builds a server with a non-nil fake resolver and a non-nil
// fake health recorder already wired in, so any test can reach /internal/*
// simply by setting cfg.InternalToken and populating ts.resolver / ts.health.
// The handful of tests proving the *absence* of one internal route when its
// own collaborator is not supplied use newTestServerNoResolver or
// newTestServerNoHealthRecorder instead, since those need a literal nil
// passed to NewRouter, not a non-nil fake with nothing recorded.
func newTestServer(t *testing.T, cfg Config) *testServer {
	t.Helper()
	accounts := newFakeAccounts()
	routes := newFakeRouting()
	resolver := newFakeResolver()
	health := newFakeHealthRecorder()
	srv := httptest.NewServer(NewRouter(cfg, Services{Accounts: accounts, Routing: routes, Resolver: resolver, EndpointHealth: health, Endpoints: newEndpoints()}, testLogger()))
	t.Cleanup(srv.Close)
	return &testServer{Server: srv, accounts: accounts, routing: routes, resolver: resolver, health: health}
}

// newTestServerNoResolver builds a server with a literal nil resolver, for
// TestInternalResolve_NotMountedWithoutResolver.
func newTestServerNoResolver(t *testing.T, cfg Config) *testServer {
	t.Helper()
	accounts := newFakeAccounts()
	routes := newFakeRouting()
	health := newFakeHealthRecorder()
	srv := httptest.NewServer(NewRouter(cfg, Services{Accounts: accounts, Routing: routes, EndpointHealth: health, Endpoints: newEndpoints()}, testLogger()))
	t.Cleanup(srv.Close)
	return &testServer{Server: srv, accounts: accounts, routing: routes, health: health}
}

// newTestServerNoHealthRecorder builds a server with a literal nil health
// recorder, for TestInternalEndpointHealth_NotMountedWithoutRecorder — the
// health-route mirror of newTestServerNoResolver above.
func newTestServerNoHealthRecorder(t *testing.T, cfg Config) *testServer {
	t.Helper()
	accounts := newFakeAccounts()
	routes := newFakeRouting()
	resolver := newFakeResolver()
	srv := httptest.NewServer(NewRouter(cfg, Services{Accounts: accounts, Routing: routes, Resolver: resolver, Endpoints: newEndpoints()}, testLogger()))
	t.Cleanup(srv.Close)
	return &testServer{Server: srv, accounts: accounts, routing: routes, resolver: resolver}
}

// request issues one request. A string body is sent verbatim (for malformed
// JSON); anything else is marshalled.
func (ts *testServer) request(t *testing.T, method, path string, headers map[string]string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rdr = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		require.NoError(t, err)
		rdr = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(context.Background(), method, ts.URL+path, rdr)
	require.NoError(t, err)
	if rdr != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, out
}

func (ts *testServer) raw(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	headers := map[string]string{}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	return ts.request(t, method, path, headers, body)
}

func (ts *testServer) do(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	status, raw := ts.raw(t, method, path, token, body)
	if len(bytes.TrimSpace(raw)) == 0 {
		return status, nil
	}
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out), "body: %s", raw)
	return status, out
}

func (ts *testServer) doList(t *testing.T, method, path, token string, body any) (int, []map[string]any) {
	t.Helper()
	status, raw := ts.raw(t, method, path, token, body)
	var out []map[string]any
	require.NoError(t, json.Unmarshal(raw, &out), "body: %s", raw)
	return status, out
}

// registerUser registers email and returns its plaintext API key.
func (ts *testServer) registerUser(t *testing.T, email string) string {
	t.Helper()
	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": email})
	require.Equal(t, http.StatusCreated, status)
	key, ok := body["api_key"].(string)
	require.True(t, ok, "api_key missing from register response: %v", body)
	return key
}

// addDomain registers a domain and returns its id.
func (ts *testServer) addDomain(t *testing.T, token, name string) string {
	t.Helper()
	status, body := ts.do(t, http.MethodPost, "/v1/domains", token, map[string]any{"domain": name})
	require.Equal(t, http.StatusCreated, status)
	id, ok := body["id"].(string)
	require.True(t, ok, "id missing from domain response: %v", body)
	return id
}

// --- tests ------------------------------------------------------------------

func TestRegister_OpenReturns201WithKeyAndUser(t *testing.T) {
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "a@b.test"})

	require.Equal(t, http.StatusCreated, status)
	user, ok := body["user"].(map[string]any)
	require.True(t, ok, "user missing: %v", body)
	assert.Equal(t, "a@b.test", user["email"])
	assert.NotEmpty(t, user["id"])
	assert.NotEmpty(t, user["created_at"])

	key, ok := body["api_key"].(string)
	require.True(t, ok, "api_key missing: %v", body)
	assert.True(t, strings.HasPrefix(key, account.KeyPrefix), "key %q lacks the mv_ prefix", key)
}

func TestRegister_InvalidEmailIs400Validation(t *testing.T) {
	ts := newTestServer(t, Config{})
	ts.accounts.setRegisterErr(account.ErrInvalidEmail)

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "nope"})

	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
	assert.NotEmpty(t, body["message"])
}

func TestRegister_TakenEmailIs409Conflict(t *testing.T) {
	ts := newTestServer(t, Config{})
	ts.accounts.setRegisterErr(account.ErrEmailTaken)

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "a@b.test"})

	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])
}

func TestRegister_TokenGateRequiresHeader(t *testing.T) {
	ts := newTestServer(t, Config{RegistrationToken: "s3cret"})
	payload := map[string]any{"email": "a@b.test"}

	t.Run("missing", func(t *testing.T) {
		status, raw := ts.request(t, http.MethodPost, "/v1/register", nil, payload)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, "forbidden", body["error"])
	})

	t.Run("wrong", func(t *testing.T) {
		headers := map[string]string{"X-Registration-Token": "wrong"}
		status, raw := ts.request(t, http.MethodPost, "/v1/register", headers, payload)
		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		assert.Equal(t, http.StatusForbidden, status)
		assert.Equal(t, "forbidden", body["error"])
	})

	t.Run("correct", func(t *testing.T) {
		headers := map[string]string{"X-Registration-Token": "s3cret"}
		status, raw := ts.request(t, http.MethodPost, "/v1/register", headers, payload)
		assert.Equal(t, http.StatusCreated, status, "body: %s", raw)
	})
}

type unavailableAccounts struct{ Accounts }

func (unavailableAccounts) Authenticate(_ context.Context, key string) (account.User, account.APIKey, error) {
	return account.User{}, account.APIKey{}, fmt.Errorf("lookup failed for %s", key)
}

func TestAuth_LookupFailureReturnsInternalWithoutCredentials(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	router := NewRouter(Config{}, Services{Accounts: unavailableAccounts{}}, log)
	req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req.Header.Set("Authorization", "Bearer mv_private")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusInternalServerError, w.Code)
	assert.JSONEq(t, `{"error":"internal","message":"`+msgInternal+`"}`, w.Body.String())
	assert.Contains(t, logs.String(), "level=ERROR")
	assert.NotContains(t, logs.String(), "mv_private")
}

func TestAuth_MissingOrBadBearerIs401(t *testing.T) {
	ts := newTestServer(t, Config{})

	var bodies [][]byte
	for _, header := range []string{"", "Basic x", "Bearer nope", "Bearer", "Bearer  mv_x", "bearer nope"} {
		headers := map[string]string{}
		if header != "" {
			headers["Authorization"] = header
		}
		status, raw := ts.request(t, http.MethodGet, "/v1/me", headers, nil)
		assert.Equal(t, http.StatusUnauthorized, status, "header %q", header)

		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body))
		assert.Equal(t, "unauthorized", body["error"], "header %q", header)
		bodies = append(bodies, raw)
	}

	// A revoked key must be indistinguishable from one that never existed.
	key := ts.registerUser(t, "a@b.test")
	keyID := ts.accounts.keyIDFor(key)
	status, _ := ts.do(t, http.MethodDelete, "/v1/keys/"+keyID, key, nil)
	require.Equal(t, http.StatusNoContent, status)

	_, revoked := ts.raw(t, http.MethodGet, "/v1/me", key, nil)
	for i, b := range bodies {
		assert.Equal(t, string(b), string(revoked), "401 body differs from case %d", i)
	}
}

func TestAuth_ValidKeyTouchesKeyAndSetsUser(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	keyID := ts.accounts.keyIDFor(key)
	require.NotEmpty(t, keyID)

	status, body := ts.do(t, http.MethodGet, "/v1/me", key, nil)

	require.Equal(t, http.StatusOK, status)
	user, ok := body["user"].(map[string]any)
	require.True(t, ok, "user missing: %v", body)
	assert.Equal(t, "a@b.test", user["email"])

	// TouchKey is asynchronous: it must never be on the request path.
	assert.Eventually(t, func() bool {
		for _, id := range ts.accounts.touchedKeys() {
			if id == keyID {
				return true
			}
		}
		return false
	}, time.Second, 10*time.Millisecond, "TouchKey was never called with %q", keyID)
}

func TestKeys_ListCreateRevoke(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")

	status, created := ts.do(t, http.MethodPost, "/v1/keys", key, map[string]any{"name": "ci"})
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, "ci", created["name"])
	assert.Nil(t, created["last_used_at"])
	plaintext, ok := created["api_key"].(string)
	require.True(t, ok, "api_key missing: %v", created)
	assert.True(t, strings.HasPrefix(plaintext, account.KeyPrefix))
	newID, ok := created["id"].(string)
	require.True(t, ok)

	status, list := ts.doList(t, http.MethodGet, "/v1/keys", key, nil)
	require.Equal(t, http.StatusOK, status)
	names := map[string]bool{}
	for _, k := range list {
		names[k["name"].(string)] = true
		assert.NotContains(t, k, "api_key", "list must never carry key material")
	}
	assert.True(t, names["ci"], "created key missing from list: %v", list)
	assert.True(t, names["default"])

	status, _ = ts.do(t, http.MethodDelete, "/v1/keys/"+newID, key, nil)
	assert.Equal(t, http.StatusNoContent, status)

	status, body := ts.do(t, http.MethodDelete, "/v1/keys/does-not-exist", key, nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

func TestDomains_CreateReturnsDNSInstructions(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")

	status, body := ts.do(t, http.MethodPost, "/v1/domains", key, map[string]any{"domain": "Example.com"})

	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, "example.com", body["domain"])
	assert.Equal(t, routing.StatusPending, body["status"])
	assert.Nil(t, body["verified_at"])

	dns, ok := body["dns"].(map[string]any)
	require.True(t, ok, "dns missing: %v", body)
	assert.Equal(t, "_mailvault.example.com", dns["txt_name"])
	assert.Equal(t, "mailvault-verify=tok0123456789", dns["txt_value"])

	// The list and get views render the same shape.
	id := body["id"].(string)
	status, got := ts.do(t, http.MethodGet, "/v1/domains/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, body["dns"], got["dns"])

	status, all := ts.doList(t, http.MethodGet, "/v1/domains", key, nil)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, all, 1)
	assert.Equal(t, "example.com", all[0]["domain"])
}

func TestDomains_VerifyMapsErrors(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.addDomain(t, key, "example.com")

	status, body := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, routing.StatusVerified, body["status"])
	assert.NotNil(t, body["verified_at"])

	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"verification failed", routing.ErrVerificationFailed, http.StatusUnprocessableEntity, "verification_failed"},
		{"dns unavailable", fmt.Errorf("%w: dns lookup failed", routing.ErrDNSUnavailable), http.StatusServiceUnavailable, "dns_unavailable"},
		{"unknown domain", routing.ErrNotFound, http.StatusNotFound, "not_found"},
		{"already verified elsewhere", routing.ErrDomainTaken, http.StatusConflict, "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts.routing.setVerifyErr(tc.err)
			t.Cleanup(func() { ts.routing.setVerifyErr(nil) })

			status, body := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.code, body["error"])
			assert.NotEmpty(t, body["message"])
		})
	}
}

// TestDomains_VerifyConflictSaysAnotherAccountHoldsIt pins the one place
// routing.ErrDomainTaken means something other than "you already added this":
// on the verify route it is another account's verified claim, and the generic
// "domain is already registered" would send the caller looking for a
// duplicate of their own that does not exist.
func TestDomains_VerifyConflictSaysAnotherAccountHoldsIt(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	id := ts.addDomain(t, key, "example.com")

	ts.routing.setVerifyErr(routing.ErrDomainTaken)
	t.Cleanup(func() { ts.routing.setVerifyErr(nil) })

	status, body := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])
	assert.Equal(t, "another account has already verified this domain", body["message"])
}

func TestAddresses_CreateValidationMapping(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	payload := map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"me@dest.test"},
	}

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, payload)
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, "hello", created["local_part"])
	assert.Equal(t, domainID, created["domain_id"])
	assert.Equal(t, "example.com", created["domain"])
	assert.Equal(t, []any{"me@dest.test"}, created["destinations"])
	assert.Equal(t, []any{}, created["endpoint_ids"], "no endpoint_ids in the request renders as [], not null")
	assert.Equal(t, true, created["enabled"])

	// A catch-all renders local_part as null.
	status, catchAll := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   nil,
		"endpoint_ids": []string{"ep-1"},
	})
	require.Equal(t, http.StatusCreated, status)
	assert.Nil(t, catchAll["local_part"])

	for _, tc := range []struct {
		name    string
		err     error
		status  int
		code    string
		mustSay string
	}{
		{"invalid local part", routing.ErrInvalidLocalPart, http.StatusBadRequest, "validation", "local part"},
		{"invalid destination", fmt.Errorf("%w: %q", routing.ErrInvalidDestination, "x"), http.StatusBadRequest, "validation", "destination"},
		{"no destinations", routing.ErrNoDestinations, http.StatusBadRequest, "validation", "destination"},
		{"too many destinations", routing.ErrTooManyDestinations, http.StatusBadRequest, "validation", "10"},
		{"destination loop", routing.ErrDestinationLoop, http.StatusBadRequest, "validation", "loop"},
		{"no sinks", routing.ErrNoSinks, http.StatusBadRequest, "validation", "destination, endpoint or inbox"},
		{"catch-all destinations", routing.ErrCatchAllDestinations, http.StatusBadRequest, "validation", "endpoints and inboxes only"},
		{"too many endpoints", routing.ErrTooManyEndpoints, http.StatusBadRequest, "validation", fmt.Sprintf("%d endpoints", routing.MaxEndpoints)},
		{"invalid domain", routing.ErrInvalidDomain, http.StatusBadRequest, "validation", "domain"},
		{"address taken", routing.ErrAddressTaken, http.StatusConflict, "conflict", "exists"},
		{"unknown domain", routing.ErrNotFound, http.StatusNotFound, "not_found", "not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts.routing.setAddAddressErr(tc.err)
			t.Cleanup(func() { ts.routing.setAddAddressErr(nil) })

			status, body := ts.do(t, http.MethodPost, "/v1/addresses", key, payload)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.code, body["error"])
			msg, _ := body["message"].(string)
			assert.Contains(t, msg, tc.mustSay)
			assert.NotContains(t, msg, "routing:", "the client must never see internal error text")
		})
	}
}

func TestAddresses_ListFiltersByDomainQuery(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")
	otherID := ts.addDomain(t, key, "other.test")

	for _, id := range []string{domainID, otherID} {
		status, _ := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
			"domain_id":    id,
			"local_part":   "hello",
			"destinations": []string{"me@dest.test"},
		})
		require.Equal(t, http.StatusCreated, status)
	}

	status, all := ts.doList(t, http.MethodGet, "/v1/addresses", key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Len(t, all, 2)
	called, got := ts.routing.listArgs()
	require.True(t, called)
	assert.Nil(t, got, "an absent ?domain must pass nil, not a pointer to the empty string")

	status, filtered := ts.doList(t, http.MethodGet, "/v1/addresses?domain="+domainID, key, nil)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, filtered, 1)
	assert.Equal(t, domainID, filtered[0]["domain_id"])
	_, got = ts.routing.listArgs()
	require.NotNil(t, got)
	assert.Equal(t, domainID, *got)
}

func TestAddresses_PutAndDelete(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"me@dest.test"},
	})
	require.Equal(t, http.StatusCreated, status)
	id := created["id"].(string)

	status, updated := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"other@dest.test"},
		"enabled":      false,
	})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"other@dest.test"}, updated["destinations"])
	assert.Equal(t, false, updated["enabled"])

	status, got := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, false, got["enabled"])

	// enabled is required, not optional-with-a-zero-value. PUT replaces the
	// whole alias, so an omitted field would decode to false and silently
	// disable an alias whose destinations the caller only meant to edit —
	// mail stops arriving and the response says 200.
	status, missing := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"other@dest.test"},
	})
	require.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", missing["error"])
	assert.Equal(t, "enabled is required", missing["message"])

	// An explicit true is honoured, so the requirement is about the field
	// being present rather than about refusing to re-enable.
	status, reenabled := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"other@dest.test"}, "enabled": true,
	})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, true, reenabled["enabled"])

	status, _ = ts.do(t, http.MethodDelete, "/v1/addresses/"+id, key, nil)
	assert.Equal(t, http.StatusNoContent, status)

	status, body := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

// TestAddresses_EndpointIDsRoundTrip pins the wiring this task exists for:
// endpoint_ids sent in the request body must reach the use case and come
// back out in the response, on both create and update. fakeRouting stores
// exactly what it is given, so this fails the moment the handler stops
// passing req.EndpointIDs through — e.g. if it started passing nil instead.
// TestAddresses_PutBasedOnAStaleVersionIsAConflict is the lost update a
// read-modify-write client would otherwise cause: one client removes a
// destination, another, working from the same read, disables the alias and
// sends back the destinations it read. Without the version, the removed
// destination is back.
func TestAddresses_PutBasedOnAStaleVersionIsAConflict(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "versions@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"a@dest.test", "b@dest.test"},
	})
	require.Equal(t, http.StatusCreated, status)
	assert.EqualValues(t, 1, created["version"])
	id := created["id"].(string)

	status, updated := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test"}, "enabled": true, "version": 1,
	})
	require.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 2, updated["version"])

	status, body := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test", "b@dest.test"}, "enabled": false, "version": 1,
	})
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])

	status, got := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"a@dest.test"}, got["destinations"], "the removed destination must stay removed")
	assert.Equal(t, true, got["enabled"])
	assert.EqualValues(t, 2, got["version"])

	// Without a version the route replaces whatever is stored, as before.
	status, updated = ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test"}, "enabled": false,
	})
	require.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 3, updated["version"])

	// A version no address was ever at is a malformed request, not a conflict.
	status, body = ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"a@dest.test"}, "enabled": false, "version": -1,
	})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
}

func TestAddresses_EndpointIDsRoundTrip(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")
	domainID := ts.addDomain(t, key, "example.com")

	status, created := ts.do(t, http.MethodPost, "/v1/addresses", key, map[string]any{
		"domain_id":    domainID,
		"local_part":   "hello",
		"destinations": []string{"me@dest.test"},
		"endpoint_ids": []string{"ep-1", "ep-2"},
	})
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, []any{"ep-1", "ep-2"}, created["endpoint_ids"])
	id := created["id"].(string)

	status, got := ts.do(t, http.MethodGet, "/v1/addresses/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"ep-1", "ep-2"}, got["endpoint_ids"], "GetAddress must return what CreateAddress wrote")

	status, updated := ts.do(t, http.MethodPut, "/v1/addresses/"+id, key, map[string]any{
		"destinations": []string{"me@dest.test"},
		"endpoint_ids": []string{"ep-3"},
		"enabled":      true,
	})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"ep-3"}, updated["endpoint_ids"])
}

func TestUnknownRouteIs404JSON(t *testing.T) {
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodGet, "/v1/nope", "", nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
	assert.NotEmpty(t, body["message"])

	// A method mismatch gets the same envelope, not chi's plain text.
	status, body = ts.do(t, http.MethodGet, "/v1/register", "", nil)
	assert.Equal(t, http.StatusMethodNotAllowed, status)
	assert.Equal(t, "method_not_allowed", body["error"])
	assert.NotEmpty(t, body["message"])
}

func TestMalformedJSONIs400(t *testing.T) {
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", `{"email":`)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])

	// Unknown fields are rejected too, so a typo is never silently ignored.
	status, body = ts.do(t, http.MethodPost, "/v1/register", "", `{"email":"a@b.test","emial":"x"}`)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
}

func TestPanicYieldsJSON500(t *testing.T) {
	ts := newTestServer(t, Config{})
	ts.accounts.setPanic()

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "a@b.test"})

	assert.Equal(t, http.StatusInternalServerError, status)
	assert.Equal(t, "internal", body["error"])
	assert.NotEmpty(t, body["message"])
	assert.NotContains(t, body["message"], "boom", "a panic value must never reach the client")
}

func TestUnknownErrorIs500Internal(t *testing.T) {
	ts := newTestServer(t, Config{})
	ts.accounts.setRegisterErr(errors.New("pg: connection refused to db-primary"))

	status, body := ts.do(t, http.MethodPost, "/v1/register", "", map[string]any{"email": "a@b.test"})

	assert.Equal(t, http.StatusInternalServerError, status)
	assert.Equal(t, "internal", body["error"])
	msg, _ := body["message"].(string)
	assert.NotContains(t, msg, "db-primary", "internal error text must never be echoed")
}

// --- internal resolve endpoint -----------------------------------------------

const testInternalToken = "internal-secret-token-0123456789"

func TestInternalResolve_NotMountedWithoutToken(t *testing.T) {
	// Config{} leaves InternalToken empty. A non-nil resolver is present
	// (newTestServer always wires one in), so the token is the only thing
	// missing, and that alone must be enough to keep /internal/* unmounted.
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodGet, "/internal/v1/resolve?domain=example.test&local_part=hello", "", nil)

	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
	assert.NotEmpty(t, body["message"])
}

func TestInternalResolve_NotMountedWithoutResolver(t *testing.T) {
	// A token is configured but the resolver is a literal nil: the daemon is
	// in exactly this state until Task 5 wires a resolver in, and the route
	// must stay unmounted rather than panic on a nil resolver at request time.
	ts := newTestServerNoResolver(t, Config{InternalToken: testInternalToken})

	status, body := ts.do(t, http.MethodGet, "/internal/v1/resolve?domain=example.test&local_part=hello", "", nil)

	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

func TestInternalResolve_TokenGate(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.resolver.set("hello", "example.test", forward.Route{
		AddressID:    "addr-1",
		Destinations: []string{"dest@elsewhere.test"},
	})
	accountKey := ts.registerUser(t, "a@b.test")

	const path = "/internal/v1/resolve?domain=example.test&local_part=hello"

	var bodies [][]byte
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"missing", ""},
		{"wrong", "not-the-internal-token"},
		{"account api key", accountKey},
	} {
		status, raw := ts.raw(t, http.MethodGet, path, tc.token, nil)
		assert.Equal(t, http.StatusUnauthorized, status, tc.name)

		var body map[string]any
		require.NoError(t, json.Unmarshal(raw, &body), "%s: body %s", tc.name, raw)
		assert.Equal(t, "unauthorized", body["error"], tc.name)
		bodies = append(bodies, raw)
	}

	for i, b := range bodies {
		assert.Equal(t, string(bodies[0]), string(b), "401 body differs from case %d", i)
	}

	// Same constants as the account path: the body must be byte-identical to
	// the 401 an unauthenticated /v1/me call produces, not merely the same
	// error code.
	_, accountPath401 := ts.raw(t, http.MethodGet, "/v1/me", "", nil)
	assert.Equal(t, string(accountPath401), string(bodies[0]),
		"internal-route 401 body must match the account path's byte-for-byte")
}

func TestInternalResolve_Success(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.resolver.set("hello", "example.test", forward.Route{
		AddressID:    "addr-1",
		Destinations: []string{"dest1@elsewhere.test", "dest2@elsewhere.test"},
		ViaCatchAll:  true,
	})

	status, body := ts.do(t, http.MethodGet,
		"/internal/v1/resolve?domain=example.test&local_part=hello", testInternalToken, nil)

	require.Equal(t, http.StatusOK, status, "body: %v", body)
	assert.Equal(t, "addr-1", body["address_id"])
	assert.Equal(t, []any{"dest1@elsewhere.test", "dest2@elsewhere.test"}, body["destinations"])
	assert.Equal(t, true, body["via_catch_all"])

	_, hasRecipient := body["recipient"]
	assert.False(t, hasRecipient, "response must not carry a recipient key: %v", body)
}

func TestInternalResolve_SentinelMapping(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})

	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"domain not found", forward.ErrDomainNotFound, http.StatusNotFound, "domain_not_found"},
		{"domain not verified", forward.ErrDomainNotVerified, http.StatusForbidden, "domain_not_verified"},
		{"recipient not found", forward.ErrRecipientNotFound, http.StatusNotFound, "recipient_not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A local part unique to this subtest: the fake resolver is
			// shared across subtests, and an unset key already defaults to
			// ErrRecipientNotFound, which would make the other two cases
			// pass by accident if they collided on one key.
			localPart := "user-" + tc.code
			ts.resolver.set(localPart, "example.test", tc.err)

			status, body := ts.do(t, http.MethodGet,
				"/internal/v1/resolve?domain=example.test&local_part="+localPart, testInternalToken, nil)
			assert.Equal(t, tc.status, status)
			assert.Equal(t, tc.code, body["error"])
			assert.NotEmpty(t, body["message"])
		})
	}
}

func TestInternalResolve_NormalisesAndValidates(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.resolver.set("hello", "example.test", forward.Route{
		AddressID:    "addr-1",
		Destinations: []string{"dest@elsewhere.test"},
	})

	t.Run("mixed case normalises the same as already-normalised input", func(t *testing.T) {
		status, body := ts.do(t, http.MethodGet,
			"/internal/v1/resolve?domain=Example.TEST&local_part=Hello", testInternalToken, nil)
		require.Equal(t, http.StatusOK, status, "body: %v", body)
		assert.Equal(t, "addr-1", body["address_id"])
	})

	t.Run("missing local_part is 400 validation", func(t *testing.T) {
		status, body := ts.do(t, http.MethodGet,
			"/internal/v1/resolve?domain=example.test", testInternalToken, nil)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "validation", body["error"])
	})

	t.Run("missing domain is 400 validation", func(t *testing.T) {
		status, body := ts.do(t, http.MethodGet,
			"/internal/v1/resolve?local_part=hello", testInternalToken, nil)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "validation", body["error"])
	})

	t.Run("unnormalisable domain is 400 validation", func(t *testing.T) {
		status, body := ts.do(t, http.MethodGet,
			"/internal/v1/resolve?domain=exa..mple&local_part=hello", testInternalToken, nil)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "validation", body["error"])
	})
}

func TestInternalResolve_InternalTokenIsRejectedOnPublicRoutes(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})

	status, body := ts.do(t, http.MethodGet, "/v1/me", testInternalToken, nil)

	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "unauthorized", body["error"])
}

// TestInternalResolve_IncludesVerifiedEndpointsAndOmitsVerifyToken is the
// wire-shape half of Task 10: resolve must carry an endpoint's public key,
// URL, format and id — everything a POST needs — and nothing a compromised
// smtp pod could use to re-verify an endpoint or enumerate a user's estate.
// forward.Endpoint has no field for the verification token at all, so the
// raw-body assertion below is a belt-and-braces pin against that ever
// changing, not a check on today's json tags alone.
func TestInternalResolve_IncludesVerifiedEndpointsAndOmitsVerifyToken(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.resolver.set("hello", "example.test", forward.Route{
		AddressID: "addr-1",
		Endpoints: []forward.Endpoint{{
			ID:           "ep-1",
			URL:          "https://hooks.test/m",
			AgeRecipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
			Format:       "json",
			Encrypt:      true,
		}},
	})

	status, raw := ts.raw(t, http.MethodGet,
		"/internal/v1/resolve?domain=example.test&local_part=hello", testInternalToken, nil)
	require.Equal(t, http.StatusOK, status, "body: %s", raw)

	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body))
	endpoints, ok := body["endpoints"].([]any)
	require.True(t, ok, "endpoints missing or wrong shape: %v", body)
	require.Len(t, endpoints, 1)

	ep, ok := endpoints[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "ep-1", ep["id"])
	assert.Equal(t, "https://hooks.test/m", ep["url"])
	assert.Equal(t, "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p", ep["age_recipient"])
	assert.Equal(t, "json", ep["format"])
	assert.Equal(t, true, ep["encrypt"])

	// The verification token is never on the wire.
	assert.NotContains(t, string(raw), "verify_token")
}

// TestInternalResolve_OmitsEndpointsWhenRouteHasNone proves an address with
// no endpoints renders "endpoints" as an empty list rather than omitting the
// key or rendering null — resolverapi.Client's decode must not have to
// special-case an absent field.
func TestInternalResolve_OmitsEndpointsWhenRouteHasNone(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.resolver.set("hello", "example.test", forward.Route{
		AddressID:    "addr-1",
		Destinations: []string{"dest@elsewhere.test"},
	})

	status, body := ts.do(t, http.MethodGet,
		"/internal/v1/resolve?domain=example.test&local_part=hello", testInternalToken, nil)
	require.Equal(t, http.StatusOK, status, "body: %v", body)
	assert.Equal(t, []any{}, body["endpoints"])
}

// --- internal endpoint-health endpoint ---------------------------------------

func TestInternalEndpointHealth_NotMountedWithoutToken(t *testing.T) {
	// Config{} leaves InternalToken empty. A non-nil health recorder is
	// present (newTestServer always wires one in), so the token is the only
	// thing missing, and that alone must be enough to keep the route
	// unmounted.
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodPost, "/internal/v1/endpoint-health", "",
		map[string]any{"endpoint_id": "ep-1", "ok": true})

	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

func TestInternalEndpointHealth_NotMountedWithoutRecorder(t *testing.T) {
	// A token is configured but the recorder is a literal nil: a deployment
	// that has not wired one up must get no health route at all, the same
	// way an absent resolver leaves /internal/v1/resolve unmounted.
	ts := newTestServerNoHealthRecorder(t, Config{InternalToken: testInternalToken})

	status, body := ts.do(t, http.MethodPost, "/internal/v1/endpoint-health", testInternalToken,
		map[string]any{"endpoint_id": "ep-1", "ok": true})

	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

func TestInternalEndpointHealth_TokenGate(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"missing", ""},
		{"wrong", "not-the-internal-token"},
	} {
		status, body := ts.do(t, http.MethodPost, "/internal/v1/endpoint-health", tc.token,
			map[string]any{"endpoint_id": "ep-1", "ok": true})
		assert.Equal(t, http.StatusUnauthorized, status, tc.name)
		assert.Equal(t, "unauthorized", body["error"], tc.name)
	}
	assert.Equal(t, 0, ts.health.count(), "an unauthorized request must never reach the recorder")
}

// TestInternalEndpointHealth_RecordsAnOutcome pins the pass-through: what the
// smtp role posts must reach the recorder with the same id, ok and reason,
// unmodified.
func TestInternalEndpointHealth_RecordsAnOutcome(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})

	status, _ := ts.do(t, http.MethodPost, "/internal/v1/endpoint-health", testInternalToken,
		map[string]any{"endpoint_id": "ep-1", "ok": false, "reason": "endpoint replied 500"})
	assert.Equal(t, http.StatusNoContent, status)

	calls := ts.health.callsFor("ep-1")
	require.Len(t, calls, 1)
	assert.False(t, calls[0].OK)
	assert.Equal(t, "endpoint replied 500", calls[0].Reason)
}

func TestInternalEndpointHealth_MissingEndpointIDIs400(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})

	status, body := ts.do(t, http.MethodPost, "/internal/v1/endpoint-health", testInternalToken,
		map[string]any{"ok": true})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
	assert.Equal(t, 0, ts.health.count(), "a request rejected for validation must never reach the recorder")
}

// TestInternalEndpointHealth_UnknownEndpointIs404 pins the one sentinel this
// handler maps specially: an endpoint deleted between resolve and delivery
// is a 404, not a 500 that would make the smtp role retry forever.
func TestInternalEndpointHealth_UnknownEndpointIs404(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.health.setErr(endpoint.ErrNotFound)

	status, body := ts.do(t, http.MethodPost, "/internal/v1/endpoint-health", testInternalToken,
		map[string]any{"endpoint_id": "ep-1", "ok": true})
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

// TestInternalEndpointHealth_UnmappedErrorIs500 proves an infrastructure
// failure the recorder returns falls through to the generic 500, exactly
// like every other unmapped error in this package.
func TestInternalEndpointHealth_UnmappedErrorIs500(t *testing.T) {
	ts := newTestServer(t, Config{InternalToken: testInternalToken})
	ts.health.setErr(errors.New("pg: connection refused to db-primary"))

	status, body := ts.do(t, http.MethodPost, "/internal/v1/endpoint-health", testInternalToken,
		map[string]any{"endpoint_id": "ep-1", "ok": true})
	assert.Equal(t, http.StatusInternalServerError, status)
	assert.Equal(t, "internal", body["error"])
	msg, _ := body["message"].(string)
	assert.NotContains(t, msg, "db-primary", "internal error text must never be echoed")
}

// TestInternalResolve_NeverLogsTheAddress uses one distinctive domain and
// local part throughout — both are attacker-supplied strings straight from
// RCPT TO on the SMTP side — and checks the captured log after a not-found
// outcome and again after a success. Neither may ever appear: not the raw
// query parameters, not embedded in a wrapped error, nowhere.
func TestInternalResolve_NeverLogsTheAddress(t *testing.T) {
	const domain = "wormhole-domain-zz.test"
	const localPart = "zeppelin-mailbox-zz"

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	accounts := newFakeAccounts()
	routes := newFakeRouting()
	resolver := newFakeResolver()
	srv := httptest.NewServer(NewRouter(Config{InternalToken: testInternalToken}, Services{Accounts: accounts, Routing: routes, Resolver: resolver, EndpointHealth: newFakeHealthRecorder(), Endpoints: newEndpoints()}, log))
	defer srv.Close()

	get := func(t *testing.T) int {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
			srv.URL+"/internal/v1/resolve?domain="+domain+"&local_part="+localPart, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+testInternalToken)
		resp, err := srv.Client().Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		_, err = io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode
	}

	status := get(t)
	require.Equal(t, http.StatusNotFound, status)
	require.NotEmpty(t, buf.String(), "the not-found outcome must still be logged (by code only)")
	assert.NotContains(t, buf.String(), domain)
	assert.NotContains(t, buf.String(), localPart)

	buf.Reset()
	resolver.set(localPart, domain, forward.Route{
		AddressID:    "addr-1",
		Destinations: []string{"dest@elsewhere.test"},
	})

	status = get(t)
	require.Equal(t, http.StatusOK, status)
	require.NotEmpty(t, buf.String(), "the success outcome must still be logged (by code only)")
	assert.NotContains(t, buf.String(), domain)
	assert.NotContains(t, buf.String(), localPart)
}

// TestDomains_DNSCarriesTheMXHostWhenConfigured pins the field the CLI needs
// to tell a user where to point their mail. Proving ownership with the TXT
// record is only half of setting a domain up; without the MX nothing is
// delivered, and the client cannot derive the MX from the API's own URL.
func TestDomains_DNSCarriesTheMXHostWhenConfigured(t *testing.T) {
	ts := newTestServer(t, Config{MXHost: "mx.example.net"})
	key := ts.registerUser(t, "a@b.test")

	status, body := ts.do(t, http.MethodPost, "/v1/domains", key, map[string]any{"domain": "example.com"})
	require.Equal(t, http.StatusCreated, status)

	dns, ok := body["dns"].(map[string]any)
	require.True(t, ok, "dns missing: %v", body)
	assert.Equal(t, "mx.example.net", dns["mx_host"])

	// Every view that renders a domain carries it, not just creation: a user
	// who comes back later with `domain show` still needs the answer.
	id := body["id"].(string)
	status, got := ts.do(t, http.MethodGet, "/v1/domains/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, body["dns"], got["dns"])

	status, verified := ts.do(t, http.MethodPost, "/v1/domains/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusOK, status)
	verifiedDNS, ok := verified["dns"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "mx.example.net", verifiedDNS["mx_host"],
		"verification is exactly when the MX becomes the next thing to do")
}

// TestDomains_DNSOmitsTheMXHostWhenNotConfigured is the safety half: a
// deployment that has not declared an MX must advertise none. Inventing one
// would silently black-hole a domain's mail, which is worse than saying
// nothing at all.
func TestDomains_DNSOmitsTheMXHostWhenNotConfigured(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "a@b.test")

	status, body := ts.do(t, http.MethodPost, "/v1/domains", key, map[string]any{"domain": "example.com"})
	require.Equal(t, http.StatusCreated, status)

	dns, ok := body["dns"].(map[string]any)
	require.True(t, ok, "dns missing: %v", body)
	assert.Empty(t, dns["mx_host"], "no MX configured must render as empty, never a guess")
}

// --- endpoints ---------------------------------------------------------------

// TestEndpoints_Lifecycle exercises create, list, verify, delete and the
// 404-after-delete, and pins the one property this whole task exists for:
// verify_token must never appear on the wire, at any level, for any request.
func TestEndpoints_Lifecycle(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "endpoints@example.test")

	status, raw := ts.raw(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name":          "prod",
		"url":           "https://hooks.example.test/mail",
		"age_recipient": testEndpointRecipient,
		"encrypt":       true,
		"format":        "json",
	})
	require.Equal(t, http.StatusCreated, status, "body: %s", raw)

	var created map[string]any
	require.NoError(t, json.Unmarshal(raw, &created))
	assert.Equal(t, "prod", created["name"])
	// The fake Challenger always succeeds, so a freshly created endpoint
	// verifies immediately.
	assert.Equal(t, endpoint.StateVerified, created["state"])

	// The verification token is never exposed, on any endpoint of the API.
	assert.NotContains(t, string(raw), "verify_token")

	id, _ := created["id"].(string)
	require.NotEmpty(t, id, "id missing: %v", created)

	status, list := ts.doList(t, http.MethodGet, "/v1/endpoints", key, nil)
	require.Equal(t, http.StatusOK, status)
	found := false
	for _, e := range list {
		if e["name"] == "prod" {
			found = true
		}
	}
	assert.True(t, found, "created endpoint missing from list: %v", list)

	status, _ = ts.do(t, http.MethodPost, "/v1/endpoints/"+id+"/verify", key, nil)
	assert.Equal(t, http.StatusOK, status)

	status, _ = ts.do(t, http.MethodDelete, "/v1/endpoints/"+id, key, nil)
	assert.Equal(t, http.StatusNoContent, status)

	status, body := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "not_found", body["error"])
}

// TestEndpoints_RejectBadInput drives every validation sentinel
// domain/endpoint's normalize can return through the real use case wired by
// newEndpoints, proving the handler's decoding and error mapping actually
// reach it rather than a fake that would accept anything.
func TestEndpoints_RejectBadInput(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "bad@example.test")

	for name, payload := range map[string]string{
		"no name":          `{"url":"https://h.test/m","encrypt":false}`,
		"bad format":       `{"name":"p","url":"https://h.test/m","encrypt":false,"format":"xml"}`,
		"encrypt, no key":  `{"name":"p","url":"https://h.test/m","encrypt":true}`,
		"bad age key":      `{"name":"p","url":"https://h.test/m","encrypt":true,"age_recipient":"nope"}`,
		"name with spaces": `{"name":"my endpoint","url":"https://h.test/m","encrypt":false}`,
	} {
		t.Run(name, func(t *testing.T) {
			status, body := ts.do(t, http.MethodPost, "/v1/endpoints", key, payload)
			assert.Equal(t, http.StatusBadRequest, status, "body: %v", body)
			assert.Equal(t, "validation", body["error"])
		})
	}
}

// TestEndpoints_UpdateRequiresEncryptExplicitly pins the field that must
// never be chosen for a caller. PATCH reads as a partial update to most
// client authors, while this route replaces the whole configuration: a body
// that simply does not mention encrypt would decode to false, the use case
// would clear the stored age recipient ("never store a key we will not
// use"), and the endpoint would start receiving customer mail in the clear
// with a 200 in reply. Spec §10: unencrypted delivery must never be
// selected implicitly by the absence of a key.
func TestEndpoints_UpdateRequiresEncryptExplicitly(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "patch@example.test")

	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name":          "prod",
		"url":           "https://hooks.example.test/mail",
		"age_recipient": testEndpointRecipient,
		"encrypt":       true,
		"format":        "json",
	})
	require.Equal(t, http.StatusCreated, status)
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)
	require.Equal(t, true, created["encrypt"])

	// The body a client author writes when they mean "just change the
	// format". It must be refused, not silently obeyed.
	status, body := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key,
		`{"name":"prod","url":"https://hooks.example.test/mail","format":"raw"}`)
	assert.Equal(t, http.StatusBadRequest, status, "body: %v", body)
	assert.Equal(t, "validation", body["error"])

	// And the stored endpoint is untouched: still encrypting, still holding
	// its key. This is the assertion that would catch a handler that
	// answered 400 after already writing.
	status, after := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, true, after["encrypt"], "a PATCH that omitted encrypt must never disable encryption")
	assert.Equal(t, testEndpointRecipient, after["age_recipient"], "nor discard the key that makes it possible")

	// The explicit form still works, in both directions — this refuses an
	// omitted field, not the ability to turn encryption off deliberately.
	status, updated := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
		"name": "prod", "url": "https://hooks.example.test/mail", "encrypt": false, "format": "raw",
	})
	require.Equal(t, http.StatusOK, status, "body: %v", updated)
	assert.Equal(t, false, updated["encrypt"])
}

// TestEndpoints_AreScopedToTheirOwner proves one account's endpoint is
// invisible to another's key, the same as every other resource in this API.
func TestEndpoints_AreScopedToTheirOwner(t *testing.T) {
	ts := newTestServer(t, Config{})
	mine := ts.registerUser(t, "mine@example.test")
	theirs := ts.registerUser(t, "theirs@example.test")

	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", mine, map[string]any{
		"name": "prod", "url": "https://h.test/m", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	status, _ = ts.do(t, http.MethodGet, "/v1/endpoints/"+id, theirs, nil)
	assert.Equal(t, http.StatusNotFound, status)
}

// TestEndpoints_VerifyFailureReturnsTheChallengeTextButNeverLogsIt is the
// carried-over requirement from Task 7: Verify's failure text — which can
// legitimately embed the endpoint's own URL — must reach the operator who
// asked, and must never reach the server log.
func TestEndpoints_VerifyFailureReturnsTheChallengeTextButNeverLogsIt(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))

	accounts := newFakeAccounts()
	routes := newFakeRouting()
	repo := newFakeEndpointRepo()
	challenger := &failingChallenger{err: errors.New("dial tcp 10.0.0.9:443: connect: connection refused")}
	endpoints := endpoint.New(repo, challenger, fakeEndpointURLChecker{}, parseAgeRecipient, log)

	srv := httptest.NewServer(NewRouter(Config{}, Services{Accounts: accounts, Routing: routes, Endpoints: endpoints}, log))
	defer srv.Close()
	ts := &testServer{Server: srv, accounts: accounts, routing: routes}

	key := ts.registerUser(t, "verify@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://10.0.0.9/hook", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	assert.Equal(t, endpoint.StatePending, created["state"], "the challenger fails, so Add must leave it pending")
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	buf.Reset()
	status, body := ts.do(t, http.MethodPost, "/v1/endpoints/"+id+"/verify", key, nil)
	require.Equal(t, http.StatusUnprocessableEntity, status)
	assert.Equal(t, "endpoint_not_verified", body["error"])
	msg, _ := body["message"].(string)
	assert.Contains(t, msg, "connection refused", "the operator asking to verify their own endpoint must see why it failed")

	assert.NotContains(t, buf.String(), "connection refused", "the challenge failure text must never reach a server log")
	assert.NotContains(t, buf.String(), "10.0.0.9", "the endpoint's own URL/IP must never reach a server log")
}

// failingChallenger always fails with err, for
// TestEndpoints_VerifyFailureReturnsTheChallengeTextButNeverLogsIt.
type failingChallenger struct{ err error }

func (f *failingChallenger) Challenge(context.Context, string, string, string) error { return f.err }

// TestEndpoints_UpdateBasedOnAStaleVersionIsAConflict is the lost update a
// read-modify-write client would otherwise cause: PATCH replaces the whole
// configuration, so a client that read the endpoint, changed one field and
// sent everything back undoes any edit made in between. Sending the version
// it read turns that into a 409 that writes nothing.
func TestEndpoints_UpdateBasedOnAStaleVersionIsAConflict(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "versions@example.test")

	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://a.example.test/hook", "encrypt": false, "format": "json",
	})
	require.Equal(t, http.StatusCreated, status)
	assert.EqualValues(t, 1, created["version"])
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	// Two clients read version 1. The first changes the format.
	status, updated := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
		"url": "https://a.example.test/hook", "encrypt": false, "format": "raw", "version": 1,
	})
	require.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 2, updated["version"])

	// The second changes the URL, and sends back the format it read.
	status, body := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
		"url": "https://b.example.test/hook", "encrypt": false, "format": "json", "version": 1,
	})
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])

	status, got := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "https://a.example.test/hook", got["url"])
	assert.Equal(t, "raw", got["format"], "the first client's edit must survive")
	assert.EqualValues(t, 2, got["version"])
}

func TestEndpoints_UpdateWithoutAVersionStillReplacesTheConfiguration(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "unversioned@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://a.example.test/hook", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	id, _ := created["id"].(string)

	for want := 2; want <= 3; want++ {
		status, updated := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
			"url": "https://a.example.test/hook", "encrypt": false, "format": "raw",
		})
		require.Equal(t, http.StatusOK, status)
		assert.EqualValues(t, want, updated["version"], "every edit advances the version, conditional or not")
	}
}

func TestEndpoints_UpdateRejectsANegativeVersion(t *testing.T) {
	ts := newTestServer(t, Config{})
	key := ts.registerUser(t, "negative@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": "https://a.example.test/hook", "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	id, _ := created["id"].(string)

	// Not a conflict: no endpoint was ever at version -1, and telling the
	// client to read again would send it round in circles.
	status, body := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
		"url": "https://a.example.test/hook", "encrypt": false, "version": -1,
	})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "validation", body["error"])
}

// TestEndpoints_VerifyOvertakenByAnEditIsAConflict pins what a client sees
// when the endpoint is repointed while its handshake is in flight: the old
// URL's answer approves nothing, the request says so with a 409 rather than
// a 200 or a 500, and the endpoint is left pending at its new URL.
func TestEndpoints_VerifyOvertakenByAnEditIsAConflict(t *testing.T) {
	const oldURL, newURL = "https://old.example.test/hook", "https://new.example.test/hook"

	accounts := newFakeAccounts()
	routes := newFakeRouting()
	challenger := &scriptedChallenger{refuse: map[string]bool{oldURL: true, newURL: true}}
	endpoints := endpoint.New(newFakeEndpointRepo(), challenger, fakeEndpointURLChecker{}, parseAgeRecipient, testLogger())

	srv := httptest.NewServer(NewRouter(Config{}, Services{Accounts: accounts, Routing: routes, Endpoints: endpoints}, testLogger()))
	defer srv.Close()
	ts := &testServer{Server: srv, accounts: accounts, routing: routes}

	key := ts.registerUser(t, "overtaken@example.test")
	status, created := ts.do(t, http.MethodPost, "/v1/endpoints", key, map[string]any{
		"name": "prod", "url": oldURL, "encrypt": false,
	})
	require.Equal(t, http.StatusCreated, status)
	require.Equal(t, endpoint.StatePending, created["state"])
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	// From here the old URL answers its challenge, but only after a second
	// request has moved the endpoint to the new URL, which never answers.
	challenger.answer(oldURL, func() {
		status, _ := ts.do(t, http.MethodPatch, "/v1/endpoints/"+id, key, map[string]any{
			"url": newURL, "encrypt": false,
		})
		assert.Equal(t, http.StatusOK, status)
	})

	status, body := ts.do(t, http.MethodPost, "/v1/endpoints/"+id+"/verify", key, nil)
	assert.Equal(t, http.StatusConflict, status)
	assert.Equal(t, "conflict", body["error"])

	status, got := ts.do(t, http.MethodGet, "/v1/endpoints/"+id, key, nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, newURL, got["url"])
	assert.Equal(t, endpoint.StatePending, got["state"])
	assert.Nil(t, got["verified_at"])
}

// scriptedChallenger refuses the URLs it was told to refuse and accepts the
// rest, optionally running a step in the middle of one URL's handshake.
type scriptedChallenger struct {
	mu     sync.Mutex
	refuse map[string]bool
	during map[string]func()
}

// answer makes url accept its next challenge, after running during.
func (c *scriptedChallenger) answer(url string, during func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.refuse, url)
	if c.during == nil {
		c.during = map[string]func(){}
	}
	c.during[url] = during
}

func (c *scriptedChallenger) Challenge(_ context.Context, url, _, _ string) error {
	c.mu.Lock()
	refused, during := c.refuse[url], c.during[url]
	delete(c.during, url)
	c.mu.Unlock()

	if during != nil {
		during()
	}
	if refused {
		return errors.New("refused")
	}
	return nil
}

// --- well-known signing keys --------------------------------------------------

// TestWellKnownSigningKeys_IsPublicAndCarriesNoPrivateMaterial proves the
// route answers with no API key at all, and that what it publishes decodes
// to exactly an Ed25519 public key's length — 32 bytes. Anything longer
// would be a private key that escaped, which is the failure this test
// exists to catch.
func TestWellKnownSigningKeys_IsPublicAndCarriesNoPrivateMaterial(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	ts := newTestServer(t, Config{SigningKeys: []SigningKey{
		{ID: "2026-09", Alg: "ed25519", PublicKey: base64.StdEncoding.EncodeToString(pub)},
	}})

	// No API key: receivers must be able to fetch this without an account.
	status, body := ts.do(t, http.MethodGet, "/.well-known/mailvault-webhook-keys", "", nil)
	require.Equal(t, http.StatusOK, status)

	keysRaw, ok := body["keys"].([]any)
	require.True(t, ok, "keys missing or wrong shape: %v", body)
	require.NotEmpty(t, keysRaw)
	key, ok := keysRaw[0].(map[string]any)
	require.True(t, ok, "key entry wrong shape: %v", keysRaw[0])
	assert.Equal(t, "ed25519", key["alg"])

	pk, _ := key["public_key"].(string)
	require.NotEmpty(t, pk)
	raw, err := base64.StdEncoding.DecodeString(pk)
	require.NoError(t, err)
	assert.Len(t, raw, 32)
}

// TestWellKnownSigningKeys_NoKeysConfiguredRendersAnEmptyList proves an
// unconfigured deployment answers with an empty list rather than a 404 —
// see router.go for why the route is mounted unconditionally.
func TestWellKnownSigningKeys_NoKeysConfiguredRendersAnEmptyList(t *testing.T) {
	ts := newTestServer(t, Config{})

	status, body := ts.do(t, http.MethodGet, "/.well-known/mailvault-webhook-keys", "", nil)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{}, body["keys"])
}
