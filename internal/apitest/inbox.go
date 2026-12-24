package apitest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/mailvault/mailvault/domain/inbox"
)

// storedInbox is one inbox and its mail, in ascending seq.
type storedInbox struct {
	inbox.Inbox
	messages []storedMessage
}

type storedMessage struct {
	inbox.Message
	key string // idempotency key
}

// view is the inbox with what it holds counted from its messages.
func (b *storedInbox) view() inbox.Inbox {
	i := b.Inbox
	for _, m := range b.messages {
		i.Messages++
		i.Bytes += int64(m.Size)
	}
	return i
}

// DepositInbox stores ciphertext in an inbox as the delivery path would,
// through the real use case, and returns its seq. Depositing the same bytes
// for the same recipient again returns the first seq. ciphertext must be a
// binary age file; any error fails the test.
func (s *Store) DepositInbox(t testing.TB, inboxID, recipient string, ciphertext []byte) int64 {
	t.Helper()
	sum := sha256.Sum256(append([]byte(recipient+"\x00"), ciphertext...))
	key := hex.EncodeToString(sum[:])

	_, err := s.inboxUC.Deposit(context.Background(), inbox.Deposit{
		InboxID:        inboxID,
		Recipient:      recipient,
		IdempotencyKey: key,
		Ciphertext:     ciphertext,
	})
	if err != nil {
		t.Fatalf("apitest: depositing into inbox %s: %v", inboxID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.inboxes[inboxID]; ok {
		for _, m := range b.messages {
			if m.key == key {
				return m.Seq
			}
		}
	}
	t.Fatalf("apitest: the message deposited into inbox %s is gone", inboxID)
	return 0
}

// --- inbox.Repository -------------------------------------------------------
//
// A type of its own because Store's Create, List, Get and Delete are already
// endpoint.Repository's. It shares the Store's lock and state.

type inboxRepo struct{ s *Store }

var _ inbox.Repository = inboxRepo{}

// owned returns userID's inbox id, or ErrNotFound. The caller holds the lock.
func (r inboxRepo) owned(userID, id string) (*storedInbox, error) {
	b, ok := r.s.inboxes[id]
	if !ok || b.UserID != userID {
		return nil, inbox.ErrNotFound
	}
	return b, nil
}

func (r inboxRepo) Create(_ context.Context, userID, name, ageRecipient string, maxPerUser int) (inbox.Inbox, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	var count int
	var taken bool
	for _, b := range r.s.inboxes {
		if b.UserID == userID {
			count++
			taken = taken || b.Name == name
		}
	}
	if count >= maxPerUser {
		return inbox.Inbox{}, inbox.ErrTooManyInboxes
	}
	if taken {
		return inbox.Inbox{}, inbox.ErrNameTaken
	}

	i := inbox.Inbox{ID: newID(), UserID: userID, Name: name, AgeRecipient: ageRecipient, CreatedAt: r.s.tick()}
	i.UpdatedAt = i.CreatedAt
	r.s.inboxes[i.ID] = &storedInbox{Inbox: i}
	return i, nil
}

func (r inboxRepo) List(_ context.Context, userID string) ([]inbox.Inbox, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	var out []inbox.Inbox
	for _, b := range r.s.inboxes {
		if b.UserID == userID {
			out = append(out, b.view())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (r inboxRepo) Get(_ context.Context, userID, id string) (inbox.Inbox, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	b, err := r.owned(userID, id)
	if err != nil {
		return inbox.Inbox{}, err
	}
	return b.view(), nil
}

// Delete removes the inbox and its mail, and detaches it from every address.
func (r inboxRepo) Delete(_ context.Context, userID, id string) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, err := r.owned(userID, id); err != nil {
		return err
	}
	delete(r.s.inboxes, id)
	for aid, a := range r.s.addresses {
		if a.InboxID != nil && *a.InboxID == id {
			a.InboxID = nil
			r.s.addresses[aid] = a
		}
	}
	return nil
}

func (r inboxRepo) Deposit(_ context.Context, d inbox.Deposit, lim inbox.Limits) (bool, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	b, ok := r.s.inboxes[d.InboxID]
	if !ok {
		return false, inbox.ErrNotFound
	}
	// A retransmission needs no room, so it is checked before the limits.
	if slices.ContainsFunc(b.messages, func(m storedMessage) bool { return m.key == d.IdempotencyKey }) {
		return false, nil
	}
	held := b.view()
	if held.Messages+1 > lim.MaxMessages || held.Bytes+int64(len(d.Ciphertext)) > lim.MaxBytes {
		return false, inbox.ErrFull
	}

	b.LastSeq++
	b.messages = append(b.messages, storedMessage{
		key: d.IdempotencyKey,
		Message: inbox.Message{
			InboxID:    d.InboxID,
			Seq:        b.LastSeq,
			Recipient:  d.Recipient,
			ReceivedAt: d.ReceivedAt,
			Size:       len(d.Ciphertext),
			Ciphertext: slices.Clone(d.Ciphertext),
		},
	})
	return true, nil
}

func (r inboxRepo) ListMessages(_ context.Context, userID, inboxID string, q inbox.Query) ([]inbox.Message, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	b, err := r.owned(userID, inboxID)
	if err != nil {
		return nil, err
	}
	var out []inbox.Message
	for _, m := range b.messages {
		if len(out) == q.Limit {
			break
		}
		if m.Seq > q.Since && (q.To == "" || m.Recipient == q.To) {
			meta := m.Message
			meta.Ciphertext = nil
			out = append(out, meta)
		}
	}
	return out, nil
}

// message returns where userID's message seq is, or ErrNotFound. The caller
// holds the lock.
func (r inboxRepo) message(userID, inboxID string, seq int64) (*storedInbox, int, error) {
	b, err := r.owned(userID, inboxID)
	if err != nil {
		return nil, 0, err
	}
	i := slices.IndexFunc(b.messages, func(m storedMessage) bool { return m.Seq == seq })
	if i < 0 {
		return nil, 0, inbox.ErrNotFound
	}
	return b, i, nil
}

func (r inboxRepo) GetMessage(_ context.Context, userID, inboxID string, seq int64) (inbox.Message, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	b, i, err := r.message(userID, inboxID, seq)
	if err != nil {
		return inbox.Message{}, err
	}
	m := b.messages[i].Message
	m.Ciphertext = slices.Clone(m.Ciphertext)
	return m, nil
}

func (r inboxRepo) DeleteMessage(_ context.Context, userID, inboxID string, seq int64) error {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	b, i, err := r.message(userID, inboxID, seq)
	if err != nil {
		return err
	}
	b.messages = slices.Delete(b.messages, i, i+1)
	return nil
}

func (r inboxRepo) DeleteExpired(_ context.Context, before time.Time) (int64, error) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	var n int64
	for _, b := range r.s.inboxes {
		had := len(b.messages)
		b.messages = slices.DeleteFunc(b.messages, func(m storedMessage) bool { return m.ReceivedAt.Before(before) })
		n += int64(had - len(b.messages))
	}
	return n, nil
}
