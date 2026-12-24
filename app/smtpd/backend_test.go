package smtpd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBucketKeyGroupsIPv6PeersByTheirRouted64(t *testing.T) {
	// A /64 is the normal residential and hosting allocation. Bucketing by
	// the full /128 address would let any spammer with one routed /64 bypass
	// the per-IP limit entirely just by cycling the low bits, so two
	// addresses sharing a /64 must share a limiter bucket.
	a := bucketKey("2001:db8:1234:5678::1")
	b := bucketKey("2001:db8:1234:5678:aaaa:bbbb:cccc:dddd")

	assert.Equal(t, a, b, "addresses in the same /64 must bucket together")
}

func TestBucketKeySeparatesDifferentIPv6Slash64s(t *testing.T) {
	a := bucketKey("2001:db8:1234:5678::1")
	b := bucketKey("2001:db8:1234:9999::1")

	assert.NotEqual(t, a, b, "addresses in different /64s must not share a bucket")
}

func TestBucketKeyLeavesIPv4Unchanged(t *testing.T) {
	assert.Equal(t, "192.0.2.10", bucketKey("192.0.2.10"))
	assert.Equal(t, "10.0.0.1", bucketKey("10.0.0.1"))
}

func TestBucketKeyFallsBackToTheRawStringWhenUnparseable(t *testing.T) {
	// remoteIP's existing contract for an unparseable host (e.g. a unix
	// socket path or malformed address) is to return it unchanged.
	assert.Equal(t, "not-an-ip", bucketKey("not-an-ip"))
}
