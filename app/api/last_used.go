package api

import (
	"context"
	"sync"
	"time"

	"github.com/mailvault/mailvault/domain/account"
)

const (
	// lastUsedPrecision is how exact a key's last-used time is kept. A key
	// used again within it is not written again: "used just now" is already
	// what the row says. So last-used can trail the truth by up to this
	// much, and a key in constant use costs one write a minute, not one a
	// request.
	lastUsedPrecision = time.Minute

	// touchTimeout bounds one last-used write. It is short on purpose: the
	// request it belongs to has already been answered, so a slow database
	// must not leave writes queueing behind it.
	touchTimeout = 2 * time.Second

	// touchWrites is how many last-used writes may be under way at once,
	// over all keys. Each holds a database connection for up to
	// touchTimeout, and the requests being authenticated need the rest of
	// the pool: when every slot is taken, a write that is due is skipped and
	// the key's next request tries again.
	touchWrites = 2

	// touchTracked bounds the keys remembered as written within the last
	// lastUsedPrecision. Past it, what the stored key says still decides,
	// and touchWrites still bounds the writes.
	touchTracked = 4096
)

// lastUsed records that a key was used: in the background, never on the path
// of the request that used it, and never failing it.
//
// It writes far less often than it is told. A write is skipped when the key
// already says it was used within lastUsedPrecision, when this process
// started a write for the key that recently, or when touchWrites writes are
// already under way. A write that fails is forgotten, so the key's next
// request tries again.
type lastUsed struct {
	accounts Accounts
	slots    chan struct{}

	mu sync.Mutex
	// written is, by key id, when this process last started a write that
	// has not failed. It is what stops the requests that authenticated
	// before a write landed, and so still carry the old time, from each
	// starting another.
	written map[string]time.Time
}

func newLastUsed(accounts Accounts) *lastUsed {
	return &lastUsed{
		accounts: accounts,
		slots:    make(chan struct{}, touchWrites),
		written:  map[string]time.Time{},
	}
}

// record notes that key, as just read from the store, was used now.
func (l *lastUsed) record(key account.APIKey) {
	now := time.Now()
	if key.LastUsedAt != nil && now.Sub(*key.LastUsedAt) < lastUsedPrecision {
		return
	}
	if !l.claim(key.ID, now) {
		return
	}

	select {
	case l.slots <- struct{}{}:
	default:
		l.forget(key.ID)
		return
	}

	go func() {
		defer func() { <-l.slots }()
		// context.Background, not the request's: that one is cancelled the
		// moment the response is written, which is when this starts running.
		ctx, cancel := context.WithTimeout(context.Background(), touchTimeout)
		defer cancel()
		if err := l.accounts.TouchKey(ctx, key.ID); err != nil {
			l.forget(key.ID)
		}
	}()
}

// claim reports whether a write for keyID is due, and if so marks it started.
func (l *lastUsed) claim(keyID string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if at, ok := l.written[keyID]; ok && now.Sub(at) < lastUsedPrecision {
		return false
	}
	if len(l.written) >= touchTracked {
		for id, at := range l.written {
			if now.Sub(at) >= lastUsedPrecision {
				delete(l.written, id)
			}
		}
	}
	if len(l.written) < touchTracked {
		l.written[keyID] = now
	}
	return true
}

func (l *lastUsed) forget(keyID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.written, keyID)
}
