package routing

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeDNS struct {
	records map[string][]string
	err     error
}

func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	recs, ok := f.records[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return recs, nil
}

func TestVerifyDomain_MatchingRecordVerifies(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	dns := &fakeDNS{records: map[string][]string{"_mailvault.example.com": {"other", TXTValue(d.VerificationToken)}}}
	got, err := uc(m, dns).VerifyDomain(context.Background(), "u1", d.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusVerified, got.Status)
	assert.NotNil(t, got.VerifiedAt)
}

func TestVerifyDomain_NoMatchingRecordFails(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	for _, dns := range []*fakeDNS{
		{records: map[string][]string{}}, // NXDOMAIN
		{records: map[string][]string{"_mailvault.example.com": {"mailvault-verify=wrong"}}}, // wrong token
	} {
		_, err := uc(m, dns).VerifyDomain(context.Background(), "u1", d.ID)
		assert.ErrorIs(t, err, ErrVerificationFailed)
		got, _ := uc(m, dns).GetDomain(context.Background(), "u1", d.ID)
		assert.Equal(t, StatusFailed, got.Status)
	}
}

func TestVerifyDomain_DNSErrorLeavesStatusUnchanged(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	dns := &fakeDNS{err: &net.DNSError{Err: "timeout", IsTimeout: true, IsTemporary: true}}
	_, err := uc(m, dns).VerifyDomain(context.Background(), "u1", d.ID)
	assert.ErrorIs(t, err, ErrDNSUnavailable)
	got, _ := uc(m, dns).GetDomain(context.Background(), "u1", d.ID)
	assert.Equal(t, StatusPending, got.Status)
}

func TestVerifyDomain_ReverifyingCanRevoke(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	ok := &fakeDNS{records: map[string][]string{"_mailvault.example.com": {TXTValue(d.VerificationToken)}}}
	_, err := uc(m, ok).VerifyDomain(context.Background(), "u1", d.ID)
	require.NoError(t, err)
	gone := &fakeDNS{records: map[string][]string{}}
	_, err = uc(m, gone).VerifyDomain(context.Background(), "u1", d.ID)
	assert.ErrorIs(t, err, ErrVerificationFailed)
	got, _ := uc(m, gone).GetDomain(context.Background(), "u1", d.ID)
	assert.Equal(t, StatusFailed, got.Status)
}

func TestVerifyDomain_OtherUsersDomainIsNotFound(t *testing.T) {
	m := newMem()
	d, _ := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	_, err := uc(m, &fakeDNS{}).VerifyDomain(context.Background(), "u2", d.ID)
	assert.ErrorIs(t, err, ErrNotFound)
}

// TestVerifyDomain_AnotherAccountAlreadyVerifiedIsRefused pins the
// anti-squatting rule's use-case half: two accounts may both claim
// a domain and both publish a TXT record, but only one may end up verified.
// The loser's row must be left `failed`, not `pending` and not `verified`: a
// row that says "verified" while the database refused to record it would be
// an alias list that silently forwards nothing.
func TestVerifyDomain_AnotherAccountAlreadyVerifiedIsRefused(t *testing.T) {
	m := newMem()
	first, err := uc(m, nil).AddDomain(context.Background(), "u1", "example.com")
	require.NoError(t, err)
	second, err := uc(m, nil).AddDomain(context.Background(), "u2", "example.com")
	require.NoError(t, err)

	// Both accounts publish a matching record; only the token differs.
	firstDNS := &fakeDNS{records: map[string][]string{"_mailvault.example.com": {TXTValue(first.VerificationToken)}}}
	secondDNS := &fakeDNS{records: map[string][]string{"_mailvault.example.com": {TXTValue(second.VerificationToken)}}}

	_, err = uc(m, firstDNS).VerifyDomain(context.Background(), "u1", first.ID)
	require.NoError(t, err)

	_, err = uc(m, secondDNS).VerifyDomain(context.Background(), "u2", second.ID)
	assert.ErrorIs(t, err, ErrDomainTaken)

	got, err := uc(m, nil).GetDomain(context.Background(), "u2", second.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusFailed, got.Status,
		"the losing claim must be recorded as failed, never left looking verified")
	assert.Nil(t, got.VerifiedAt)

	won, err := uc(m, nil).GetDomain(context.Background(), "u1", first.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusVerified, won.Status, "the winner keeps the domain")
}
