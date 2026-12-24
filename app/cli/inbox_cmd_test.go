package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/mailvault/mailvault/pkg/mailvault/inboxcrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addInbox creates an inbox and returns it.
func addInbox(t *testing.T, h *harness, name string) mailvault.Inbox {
	t.Helper()
	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "add", name)
	require.Equal(t, 0, code, stderr)
	var i mailvault.Inbox
	require.NoError(t, json.Unmarshal([]byte(stdout), &i))
	require.NotEmpty(t, i.ID)
	return i
}

// keyFile is where the harness's CLI keeps the key of the inbox name.
func (h *harness) keyFile(name string) string {
	return filepath.Join(filepath.Dir(h.configPath()), "inboxes", name+".key")
}

func listInboxes(t *testing.T, h *harness) []mailvault.Inbox {
	t.Helper()
	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "list")
	require.Equal(t, 0, code, stderr)
	var items []mailvault.Inbox
	require.NoError(t, json.Unmarshal([]byte(stdout), &items))
	return items
}

// deposit stores one message for recipient in box.
func deposit(t *testing.T, h *harness, box mailvault.Inbox, recipient, body string) int64 {
	t.Helper()
	r, err := age.ParseX25519Recipient(box.AgeRecipient)
	require.NoError(t, err)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	require.NoError(t, err)
	_, err = io.WriteString(w, body)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return h.store.DepositInbox(t, box.ID, recipient, buf.Bytes())
}

func TestInboxAdd_WritesTheKeyBeforeCallingTheAPI(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, _, stderr := h.run(t, "--api-url", "http://127.0.0.1:1", "inbox", "add", "main")
	assert.Equal(t, 7, code, stderr)
	assert.FileExists(t, h.keyFile("main"))
}

func TestInboxAdd_AFailedKeyWriteCreatesNoInbox(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	require.NoError(t, os.WriteFile(filepath.Dir(h.keyFile("main")), nil, 0o600))

	code, _, _ := h.run(t, "inbox", "add", "main")
	assert.NotEqual(t, 0, code)
	assert.Empty(t, listInboxes(t, h))
}

func TestInboxAdd_RejectsNamesThatAreNotFileSafe(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	for _, name := range []string{"../x", "a/b", ".", "", "a\x00b", strings.Repeat("a", 65)} {
		code, _, stderr := h.run(t, "inbox", "add", name)
		assert.Equal(t, 2, code, "%q: %s", name, stderr)
	}

	var files []string
	require.NoError(t, filepath.WalkDir(h.configDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, path)
		}
		return err
	}))
	assert.Equal(t, []string{h.configPath()}, files, "only the config file may exist")
	assert.Empty(t, listInboxes(t, h))
}

func TestInboxAdd_WithRecipientWritesNoFile(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "add", "main", "--recipient", testAgeRecipient)
	require.Equal(t, 0, code, stderr)
	var i mailvault.Inbox
	require.NoError(t, json.Unmarshal([]byte(stdout), &i))
	assert.Equal(t, testAgeRecipient, i.AgeRecipient)
	assert.NoFileExists(t, h.keyFile("main"))

	// An empty value is refused, not a request for a new key.
	code, _, _ = h.run(t, "inbox", "add", "other", "--recipient", "")
	assert.Equal(t, 2, code)
	assert.NoFileExists(t, h.keyFile("other"))

	// Surrounding whitespace is not sent.
	code, stdout, stderr = h.run(t, "--output", "json", "inbox", "add", "third", "--recipient", " "+testAgeRecipient+"\n")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, json.Unmarshal([]byte(stdout), &i))
	assert.Equal(t, testAgeRecipient, i.AgeRecipient)
}

func TestInboxAdd_PrintsWhereTheKeyIsAndThatLosingItLosesTheMail(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "add", "main")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, h.keyFile("main"))
	assert.Contains(t, stderr, "cannot be read by anyone")

	var i mailvault.Inbox
	require.NoError(t, json.Unmarshal([]byte(stdout), &i), "stdout is the inbox alone")

	data, err := os.ReadFile(h.keyFile("main"))
	require.NoError(t, err)
	identity, err := inboxcrypt.ParseIdentityFile(data)
	require.NoError(t, err)
	recipient, err := inboxcrypt.Recipient(identity)
	require.NoError(t, err)
	assert.Equal(t, recipient, i.AgeRecipient, "the server gets the public half of the key on disk")
	assert.NotContains(t, stdout+stderr, "AGE-SECRET-KEY")

	code, stdout, stderr = h.run(t, "inbox", "add", "text")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "text")
	assert.NotContains(t, stdout+stderr, "AGE-SECRET-KEY")
}

func TestInboxAdd_ANameTakenIsAConflictAndKeepsTheKey(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addInbox(t, h, "main")
	before, err := os.ReadFile(h.keyFile("main"))
	require.NoError(t, err)

	code, _, stderr := h.run(t, "inbox", "add", "main")
	assert.Equal(t, 5, code, stderr)
	after, err := os.ReadFile(h.keyFile("main"))
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestInboxListShow(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)

	code, stdout, stderr := h.run(t, "inbox", "list")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "No inboxes")
	code, stdout, stderr = h.run(t, "--output", "json", "inbox", "list")
	require.Equal(t, 0, code, stderr)
	assert.JSONEq(t, `[]`, stdout)

	box := addInbox(t, h, "main")

	code, stdout, stderr = h.run(t, "inbox", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "NAME")
	assert.Contains(t, stdout, "main")
	assert.Contains(t, stdout, box.AgeRecipient)

	for _, arg := range []string{"main", box.ID} {
		code, stdout, stderr = h.run(t, "--output", "json", "inbox", "show", arg)
		require.Equal(t, 0, code, stderr)
		var got mailvault.Inbox
		require.NoError(t, json.Unmarshal([]byte(stdout), &got))
		assert.Equal(t, box.ID, got.ID)
	}

	code, stdout, stderr = h.run(t, "inbox", "show", "main")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, box.ID)
	assert.Contains(t, stdout, box.AgeRecipient)
}

func TestInboxRm_DeletesTheInboxAndKeepsTheKey(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addInbox(t, h, "main")

	code, _, stderr := h.run(t, "inbox", "rm", "main")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "--force")
	assert.Len(t, listInboxes(t, h), 1)

	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "rm", "main", "--force")
	require.Equal(t, 0, code, stderr)
	assert.JSONEq(t, `{"status":"ok"}`, stdout)
	assert.Contains(t, stderr, "left in place")
	assert.Contains(t, stderr, h.keyFile("main"))
	assert.FileExists(t, h.keyFile("main"))
	assert.Empty(t, listInboxes(t, h))

	// An inbox made with a key held elsewhere has no file to speak of.
	code, _, stderr = h.run(t, "inbox", "add", "other", "--recipient", testAgeRecipient)
	require.Equal(t, 0, code, stderr)
	code, _, stderr = h.run(t, "inbox", "rm", "other", "--force")
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, stderr, "left in place")
}

func TestInboxCursor_PrintsLastSeq(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	box := addInbox(t, h, "main")

	code, stdout, stderr := h.run(t, "inbox", "cursor", "main")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "0\n", stdout)

	deposit(t, h, box, "a@example.com", "one")
	deposit(t, h, box, "a@example.com", "two")

	code, stdout, stderr = h.run(t, "inbox", "cursor", box.ID)
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "2\n", stdout)

	code, stdout, stderr = h.run(t, "--output", "json", "inbox", "cursor", "main")
	require.Equal(t, 0, code, stderr)
	assert.JSONEq(t, `{"cursor":2}`, stdout)
}

func TestInboxMessages_ListsMetadataWithoutAKey(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	box := addInbox(t, h, "main")
	require.NoError(t, os.Remove(h.keyFile("main")))

	code, stdout, stderr := h.run(t, "inbox", "messages", "main")
	require.Equal(t, 0, code, stderr)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "No messages")

	deposit(t, h, box, "a@example.com", "one")
	deposit(t, h, box, "b@example.com", "two")
	deposit(t, h, box, "a@example.com", "three")

	seqs := func(args ...string) []int64 {
		code, stdout, stderr := h.run(t, append([]string{"--output", "json", "inbox", "messages", "main"}, args...)...)
		require.Equal(t, 0, code, stderr)
		var page mailvault.InboxMessagePage
		require.NoError(t, json.Unmarshal([]byte(stdout), &page))
		out := []int64{}
		for _, m := range page.Messages {
			assert.Empty(t, m.Ciphertext)
			out = append(out, m.Seq)
		}
		return out
	}
	assert.Equal(t, []int64{1, 2, 3}, seqs())
	assert.Equal(t, []int64{1, 3}, seqs("--to", "a@example.com"))
	assert.Equal(t, []int64{3}, seqs("--since", "2"))
	assert.Equal(t, []int64{1}, seqs("--limit", "1"))

	code, stdout, stderr = h.run(t, "inbox", "messages", "main")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "SEQ")
	assert.Contains(t, stdout, "b@example.com")
}

func TestInboxDrop_DeletesOneMessage(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	box := addInbox(t, h, "main")
	deposit(t, h, box, "a@example.com", "one")
	deposit(t, h, box, "a@example.com", "two")

	for _, seq := range []string{"x", "0", "-1", "1.5"} {
		code, _, stderr := h.run(t, "inbox", "drop", "main", "--", seq)
		assert.Equal(t, 2, code, "%q: %s", seq, stderr)
	}

	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "drop", "main", "1")
	require.Equal(t, 0, code, stderr)
	assert.JSONEq(t, `{"status":"ok"}`, stdout)
	assert.Equal(t, 1, listInboxes(t, h)[0].Messages)

	code, _, _ = h.run(t, "inbox", "drop", "main", "1")
	assert.Equal(t, 4, code)
}

func TestInbox_AnUnknownNameIsNotFound(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	addInbox(t, h, "main")

	for _, args := range [][]string{
		{"show", "nope"}, {"rm", "nope", "--force"}, {"cursor", "nope"},
		{"messages", "nope"}, {"drop", "nope", "1"}, {"show", "Main"}, {"rm", "../main", "--force"},
	} {
		code, _, stderr := h.run(t, append([]string{"inbox"}, args...)...)
		assert.Equal(t, 4, code, "%v: %s", args, stderr)
	}
}

// A key file holds the public and secret strings on adjacent lines, so the
// wrong one is easy to paste. It must not leave the machine.
func TestInboxAdd_RefusesASecretKeyAsTheRecipient(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	identity, recipient, err := inboxcrypt.NewIdentity()
	require.NoError(t, err)
	wholeFile := string(inboxcrypt.FormatIdentityFile(identity, recipient, keyTime))
	require.True(t, strings.HasPrefix(wholeFile, "# created:"))

	for _, value := range []string{identity, "  " + strings.ToLower(identity) + "\n", "Age-Secret-Key-1QQQQ", wholeFile} {
		for _, output := range []string{"text", "json"} {
			code, stdout, stderr := h.run(t, "--api-url", srv.URL, "--output", output, "inbox", "add", "main", "--recipient", value)
			assert.Equal(t, 2, code, stderr)
			assert.Contains(t, stderr, "age1")
			_, secret, _ := strings.Cut(strings.ToUpper(strings.TrimSpace(value)), "AGE-SECRET-KEY-")
			assert.NotContains(t, strings.ToUpper(stdout+stderr), secret)
		}
	}
	// Anything else that is not a public key stays on the machine too.
	code, stdout, stderr := h.run(t, "--api-url", srv.URL, "inbox", "add", "main", "--recipient", "correct horse battery staple")
	assert.Equal(t, 2, code, stderr)
	assert.Contains(t, stderr, "not an age recipient")
	assert.NotContains(t, stdout+stderr, "horse")

	assert.Zero(t, requests.Load(), "nothing may be sent")
	assert.NoFileExists(t, h.keyFile("main"))
}

// On a catch-all the local part is the sender's choice.
func TestInboxMessages_EscapesControlCharactersInTheRecipient(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	box := addInbox(t, h, "main")
	deposit(t, h, box, "\x1b[31mevil@example.com", "one")

	code, stdout, stderr := h.run(t, "inbox", "messages", "main")
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, stdout+stderr, "\x1b")
	assert.Contains(t, stdout, `\x1b[31mevil@example.com`)
}

func TestInboxAdd_AFailureAfterANewKeySaysWhereItIs(t *testing.T) {
	h := newHarness(t)
	h.registerAccount(t)
	code, _, stderr := h.run(t, "inbox", "add", "main", "--recipient", testAgeRecipient)
	require.Equal(t, 0, code, stderr)

	code, _, stderr = h.run(t, "inbox", "add", "main")
	assert.Equal(t, 5, code, stderr)
	assert.FileExists(t, h.keyFile("main"))
	assert.Contains(t, stderr, h.keyFile("main"))
	assert.Contains(t, stderr, "was not created")
	assert.Contains(t, stderr, "does not open the existing inbox")
	assert.NotContains(t, stderr, "AGE-SECRET-KEY")

	// The key was there already, so there is nothing new to report.
	code, _, stderr = h.run(t, "inbox", "add", "main")
	assert.Equal(t, 5, code)
	assert.NotContains(t, stderr, h.keyFile("main"))

	// With no answer, whether the inbox exists is not known.
	code, _, stderr = h.run(t, "--api-url", "http://127.0.0.1:1", "inbox", "add", "other")
	assert.Equal(t, 7, code)
	assert.Contains(t, stderr, h.keyFile("other"))
	assert.Contains(t, stderr, "may not have been created")
	assert.NotContains(t, stderr, "does not open")
}
