package routing

import (
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/mailvault/mailvault/internal/listing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memRepo is a map-backed fake Repository, same style as domain/account's.
// Domains are keyed by id. Uniqueness mirrors the real schema exactly: a
// domain name is unique per user (a second claim by the same user is
// ErrDomainTaken), and unique globally only among *verified* rows — the
// partial index idx_domains_one_verified, enforced here in SetDomainStatus
// the same way Postgres enforces it. Addresses are keyed by id; a domain may
// have at most one catch-all (nil LocalPart) and at most one address per
// (domain_id, local_part).
type memRepo struct {
	domains   map[string]Domain
	addresses map[string]Address
	seq       int

	// listed is every query ListAddresses was given, and listedDomains
	// every one ListDomains was.
	listed        []AddressQuery
	listedDomains []DomainQuery

	// meanwhile, when set, runs once just before the named repository call
	// takes effect: what another request, or the recheck job, did between
	// this request's read and its write.
	meanwhile map[string]func()

	// askedTokens is every token list ClaimantWithRecord was given.
	askedTokens [][]string
	// failRecord makes RecordTXTCheck fail for a domain id.
	failRecord map[string]error
}

// interleave runs and forgets what was set to happen before call.
func (m *memRepo) interleave(call string) {
	if f := m.meanwhile[call]; f != nil {
		delete(m.meanwhile, call)
		f()
	}
}

func newMem() *memRepo {
	return &memRepo{domains: map[string]Domain{}, addresses: map[string]Address{}}
}

func (m *memRepo) nextID(prefix string) string {
	m.seq++
	return prefix + strconv.Itoa(m.seq)
}

func (m *memRepo) CreateDomain(_ context.Context, userID, name, token string) (Domain, error) {
	for _, d := range m.domains {
		if d.UserID == userID && d.Name == name {
			return Domain{}, ErrDomainTaken
		}
	}
	d := Domain{
		ID:                m.nextID("d"),
		UserID:            userID,
		Name:              name,
		Status:            StatusPending,
		VerificationToken: token,
	}
	m.domains[d.ID] = d
	return d, nil
}

func (m *memRepo) ListDomains(_ context.Context, userID string, q DomainQuery) ([]Domain, error) {
	m.listedDomains = append(m.listedDomains, q)
	var out []Domain
	for _, d := range m.domains {
		if d.UserID == userID && (q.Name == nil || d.Name == *q.Name) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memRepo) GetDomain(_ context.Context, userID, id string) (Domain, error) {
	d, ok := m.domains[id]
	if !ok || d.UserID != userID {
		return Domain{}, ErrNotFound
	}
	return d, nil
}

func (m *memRepo) DeleteDomain(_ context.Context, userID, id string) error {
	d, ok := m.domains[id]
	if !ok || d.UserID != userID {
		return ErrNotFound
	}
	delete(m.domains, id)
	return nil
}

func (m *memRepo) SetDomainStatus(_ context.Context, id, status string, verifiedAt *time.Time) error {
	d, ok := m.domains[id]
	if !ok {
		return ErrNotFound
	}
	if status == StatusVerified {
		for otherID, other := range m.domains {
			if otherID != id && other.Name == d.Name && other.Status == StatusVerified {
				return ErrDomainTaken
			}
		}
	}
	d.Status = status
	d.VerifiedAt = verifiedAt
	m.domains[id] = d
	return nil
}

func (m *memRepo) UserHostsDomain(_ context.Context, userID, name string) (bool, error) {
	for _, d := range m.domains {
		if d.UserID == userID && d.Name == name {
			return true, nil
		}
	}
	return false, nil
}

func (m *memRepo) CreateAddress(_ context.Context, userID, domainID string, localPart *string, destinations, endpointIDs []string, inboxID *string) (Address, error) {
	d, ok := m.domains[domainID]
	if !ok || d.UserID != userID {
		return Address{}, ErrNotFound
	}
	for _, a := range m.addresses {
		if a.DomainID != domainID {
			continue
		}
		if a.LocalPart == nil && localPart == nil {
			return Address{}, ErrAddressTaken
		}
		if a.LocalPart != nil && localPart != nil && *a.LocalPart == *localPart {
			return Address{}, ErrAddressTaken
		}
	}
	a := Address{
		ID:           m.nextID("a"),
		DomainID:     domainID,
		Domain:       d.Name,
		LocalPart:    localPart,
		Destinations: destinations,
		EndpointIDs:  endpointIDs,
		InboxID:      inboxID,
		Enabled:      true,
		Version:      1,
	}
	m.addresses[a.ID] = a
	return a, nil
}

// ListAddresses records the query it was given and narrows by domain. What
// the other fields select is the real repository's to get right.
func (m *memRepo) ListAddresses(_ context.Context, userID string, q AddressQuery) ([]Address, error) {
	m.listed = append(m.listed, q)
	var out []Address
	for _, a := range m.addresses {
		d, ok := m.domains[a.DomainID]
		if !ok || d.UserID != userID {
			continue
		}
		if q.DomainID != nil && a.DomainID != *q.DomainID {
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

func (m *memRepo) GetAddress(_ context.Context, userID, id string) (Address, error) {
	a, ok := m.addresses[id]
	if !ok {
		return Address{}, ErrNotFound
	}
	d, ok := m.domains[a.DomainID]
	if !ok || d.UserID != userID {
		return Address{}, ErrNotFound
	}
	a.Domain = d.Name
	return a, nil
}

func (m *memRepo) UpdateAddress(_ context.Context, userID, id string, c AddressChange) (Address, error) {
	a, ok := m.addresses[id]
	if !ok {
		return Address{}, ErrNotFound
	}
	d, ok := m.domains[a.DomainID]
	if !ok || d.UserID != userID {
		return Address{}, ErrNotFound
	}
	if c.IfVersion != 0 && c.IfVersion != a.Version {
		return Address{}, ErrVersionMismatch
	}
	a.Version++
	a.Destinations = c.Destinations
	a.EndpointIDs = c.EndpointIDs
	a.InboxID = c.InboxID
	a.Enabled = c.Enabled
	a.Domain = d.Name
	m.addresses[id] = a
	return a, nil
}

func (m *memRepo) DeleteAddress(_ context.Context, userID, id string) error {
	a, ok := m.addresses[id]
	if !ok {
		return ErrNotFound
	}
	d, ok := m.domains[a.DomainID]
	if !ok || d.UserID != userID {
		return ErrNotFound
	}
	delete(m.addresses, id)
	return nil
}

func uc(m *memRepo, dns DNSVerifier) *UseCase {
	return New(m, dns, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestAddDomain_NormalisesAndIssuesAHexToken(t *testing.T) {
	m := newMem()
	d, err := uc(m, nil).AddDomain(context.Background(), "u1", " Example.COM. ")
	require.NoError(t, err)
	assert.Equal(t, "example.com", d.Name)
	assert.Equal(t, StatusPending, d.Status)
	assert.Len(t, d.VerificationToken, 64)
	_, err = hex.DecodeString(d.VerificationToken)
	assert.NoError(t, err)
}

func TestAddDomain_RejectsInvalidAndTaken(t *testing.T) {
	m := newMem()
	_, err := uc(m, nil).AddDomain(context.Background(), "u1", "bad..domain")
	assert.ErrorIs(t, err, ErrInvalidDomain)
	_, err = uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	require.NoError(t, err)
	// A different user may claim the same name: nothing has been proven yet,
	// and refusing here would let the first account to type a name lock out
	// its real owner. Only verification is exclusive (see VerifyDomain).
	_, err = uc(m, nil).AddDomain(context.Background(), "u2", "EXAMPLE.com")
	require.NoError(t, err)
	// The same user re-adding it is a duplicate, not a second claim.
	_, err = uc(m, nil).AddDomain(context.Background(), "u1", "EXAMPLE.com")
	assert.ErrorIs(t, err, ErrDomainTaken)
}

func TestTXTNameAndValue(t *testing.T) {
	assert.Equal(t, "_mailvault.example.com", TXTName("example.com"))
	assert.Equal(t, "mailvault-verify=abc", TXTValue("abc"))
}

// An alias is stored lowercased and trimmed, so one is looked up the same
// way: asking for "Hi" finds the alias created as "hi", and asking for a
// name no alias could have is the caller's mistake, not an empty answer.
func TestListAddresses_MatchesALocalPartTheWayOneIsStored(t *testing.T) {
	ctx := context.Background()

	for asked, want := range map[string]string{"hi": "hi", "  Hi ": "hi", "SALES+eu": "sales+eu"} {
		m := newMem()
		_, err := uc(m, nil).ListAddresses(ctx, "u1", AddressQuery{LocalPart: &asked, Limit: 5})
		require.NoError(t, err, asked)
		require.Len(t, m.listed, 1)
		require.NotNil(t, m.listed[0].LocalPart)
		assert.Equal(t, want, *m.listed[0].LocalPart)
	}

	for _, asked := range []string{"", "   ", "a\x00b", "\xff"} {
		m := newMem()
		_, err := uc(m, nil).ListAddresses(ctx, "u1", AddressQuery{LocalPart: &asked, Limit: 5})
		require.ErrorIs(t, err, ErrInvalidLocalPart, "%q", asked)
		assert.Empty(t, m.listed, "%q never reaches the repository", asked)
	}
}

func TestListAddresses_PassesTheRestOfTheQueryThrough(t *testing.T) {
	m := newMem()
	domainID := "d1"
	after := listing.Position{CreatedAt: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), ID: "a7"}
	q := AddressQuery{DomainID: &domainID, CatchAll: new(true), After: &after, Limit: 42}

	_, err := uc(m, nil).ListAddresses(context.Background(), "u1", q)

	require.NoError(t, err)
	require.Len(t, m.listed, 1)
	assert.Equal(t, q, m.listed[0])
}

func TestListDomains_MatchesANameTheWayOneIsStored(t *testing.T) {
	m := newMem()
	u := uc(m, nil)
	added, err := u.AddDomain(context.Background(), "u1", "example.com")
	require.NoError(t, err)

	name := " EXAMPLE.com. "
	got, err := u.ListDomains(context.Background(), "u1", DomainQuery{Name: &name, Limit: 2})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, added.ID, got[0].ID)
	assert.Equal(t, " EXAMPLE.com. ", name, "the caller's query is not written to")

	bad := "not a domain"
	_, err = u.ListDomains(context.Background(), "u1", DomainQuery{Name: &bad, Limit: 2})
	assert.ErrorIs(t, err, ErrInvalidDomain)
}

func TestListDomains_PassesTheRestOfTheQueryThrough(t *testing.T) {
	m := newMem()
	after := listing.Position{CreatedAt: time.Unix(1, 0), ID: "d1"}
	_, err := uc(m, nil).ListDomains(context.Background(), "u1", DomainQuery{After: &after, Limit: 7})
	require.NoError(t, err)
	require.Len(t, m.listedDomains, 1)
	assert.Equal(t, DomainQuery{After: &after, Limit: 7}, m.listedDomains[0])
}
