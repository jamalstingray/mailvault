package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mailvault/mailvault/internal/agecrypt"
	"github.com/mailvault/mailvault/internal/apitest"
	"github.com/mailvault/mailvault/internal/hookpayload"
	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/mailvault/mailvault/pkg/mailvault/inboxcrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// quickInbox is an inbox configuration whose waits end soon.
func quickInbox() apitest.InboxConfig {
	return apitest.InboxConfig{
		MaxMessageBytes: 5 << 20,
		MaxMessages:     1000,
		MaxBytes:        100 << 20,
		Retention:       7 * 24 * time.Hour,
		MaxWait:         100 * time.Millisecond,
		PollInterval:    10 * time.Millisecond,
		MaxWaitsPerUser: 20,
		MaxPerUser:      10,
	}
}

// inboxHarness is a harness with an account and the inbox "main".
func inboxHarness(t *testing.T, ic apitest.InboxConfig) (*harness, mailvault.Inbox) {
	t.Helper()
	h := newHarnessWithInbox(t, ic)
	h.registerAccount(t)
	return h, addInbox(t, h, "main")
}

func rawMail(subject, body string) string {
	return "From: Sender Name <sender@example.org>\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: Mon, 07 Sep 2026 10:00:00 +0000\r\n" +
		"\r\n" + body
}

// sealMail is what the server stores for raw: its json payload, encrypted to
// the inbox.
func sealMail(t *testing.T, box mailvault.Inbox, recipient, raw string) []byte {
	t.Helper()
	payload, _, err := hookpayload.Build(hookpayload.FormatJSON, hookpayload.Input{
		DeliveryID: hookpayload.NewDeliveryID(),
		Recipient:  recipient,
		ReceivedAt: time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC),
		MailFrom:   "bounce@example.org",
		Raw:        []byte(raw),
	})
	require.NoError(t, err)
	ciphertext, err := agecrypt.Encrypt(payload, box.AgeRecipient)
	require.NoError(t, err)
	return ciphertext
}

func depositMail(t *testing.T, h *harness, box mailvault.Inbox, recipient, raw string) int64 {
	t.Helper()
	return h.store.DepositInbox(t, box.ID, recipient, sealMail(t, box, recipient, raw))
}

// depositMailAfter deposits from another goroutine once delay has passed. The
// test does not end before it has.
func depositMailAfter(t *testing.T, h *harness, box mailvault.Inbox, delay time.Duration, recipient, raw string) {
	t.Helper()
	ciphertext := sealMail(t, box, recipient, raw)
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(delay)
		h.store.DepositInbox(t, box.ID, recipient, ciphertext)
	}()
	t.Cleanup(func() { <-done })
}

// runWithIdentity runs the CLI with MAILVAULT_INBOX_IDENTITY set. The rest of
// the environment is what the harness's last run set.
func (h *harness) runWithIdentity(t *testing.T, identity string, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv(inboxIdentityEnv, identity)
	var stdout, stderr bytes.Buffer
	code := Execute(args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// proxy fronts the harness's server. intercept sees every request first, and
// reports whether it answered it.
func (h *harness) proxy(t *testing.T, intercept func(http.ResponseWriter, *http.Request) bool) string {
	t.Helper()
	target, err := url.Parse(h.srv.URL)
	require.NoError(t, err)
	forward := httputil.NewSingleHostReverseProxy(target)
	return newProxyServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !intercept(w, r) {
			forward.ServeHTTP(w, r)
		}
	}))
}

// newProxyServer serves h for the length of the test and returns its URL.
func newProxyServer(t *testing.T, h http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

// countMessageRequests is a proxy that counts the requests about messages.
func (h *harness) countMessageRequests(t *testing.T) (apiURL string, count *atomic.Int32) {
	t.Helper()
	count = new(atomic.Int32)
	return h.proxy(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/messages") {
			count.Add(1)
		}
		return false
	}), count
}

func messageCount(t *testing.T, h *harness) int {
	t.Helper()
	return listInboxes(t, h)[0].Messages
}

// readOutput is the part of the JSON output the tests look at.
type readOutput struct {
	Seq       int64  `json:"seq"`
	Inbox     string `json:"inbox"`
	Recipient string `json:"recipient"`
	Message   struct {
		Subject  string `json:"subject"`
		TextBody string `json:"text_body"`
	} `json:"message"`
}

func decodeRead(t *testing.T, stdout string) readOutput {
	t.Helper()
	var out readOutput
	require.NoError(t, json.Unmarshal([]byte(stdout), &out), "stdout: %q", stdout)
	return out
}

func requireErrorKind(t *testing.T, kind, stderr string) {
	t.Helper()
	var env struct {
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal([]byte(lastNonEmptyLine(stderr)), &env), "stderr: %q", stderr)
	assert.Equal(t, kind, env.Error)
}

func TestInboxRead_PrintsTheDecryptedMessage(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("Hello", "the body\r\n"))

	// By id too: the key file is found by the inbox's name either way.
	for _, arg := range []string{"main", box.ID} {
		code, stdout, stderr := h.run(t, "--output", "json", "inbox", "read", arg, "1")
		require.Equal(t, 0, code, stderr)
		out := decodeRead(t, stdout)
		assert.Equal(t, "Hello", out.Message.Subject)
		assert.Equal(t, "the body\r\n", out.Message.TextBody)
		assert.Equal(t, int64(1), out.Seq)
		assert.Equal(t, "main", out.Inbox)
		assert.Equal(t, "any@example.com", out.Recipient)

		// The rest of the payload is there as well.
		var all map[string]json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(stdout), &all))
		for _, key := range []string{"delivery_id", "received_at", "envelope", "authentication"} {
			assert.Contains(t, all, key)
		}
	}
}

func TestInboxRead_TextMode(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("Hello", "line one\r\nline two"))

	code, stdout, stderr := h.run(t, "inbox", "read", "main", "1")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "recipient: any@example.com\n"+
		"from:      Sender Name <sender@example.org>\n"+
		"subject:   Hello\n"+
		"date:      Mon, 07 Sep 2026 10:00:00 +0000\n"+
		"\n"+
		"line one\nline two\n", stdout)

	// A From with no name is the address alone; with no From, the envelope's.
	depositMail(t, h, box, "any@example.com", "From: bare@example.org\r\n\r\nx")
	depositMail(t, h, box, "any@example.com", "Subject: anonymous\r\n\r\nx")
	_, stdout, _ = h.run(t, "inbox", "read", "main", "2")
	assert.Contains(t, stdout, "from:      bare@example.org\n")
	_, stdout, _ = h.run(t, "inbox", "read", "main", "3")
	assert.Contains(t, stdout, "from:      bounce@example.org\n")
}

func TestInboxRead_TextModeStripsControlCharacters(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com",
		rawMail("=?utf-8?q?a=1B[31mb?=", "one\ttab\n\x1b]0;x\x07two\rthree\n"))
	// A newline in a header must not forge a line of its own.
	depositMail(t, h, box, "\x1b[2Jany@example.com", rawMail("=?utf-8?q?a=0Afrom:_forged?=", "x"))

	code, stdout, stderr := h.run(t, "inbox", "read", "main", "1")
	require.Equal(t, 0, code, stderr)
	for _, c := range []string{"\x1b", "\x07", "\r"} {
		assert.NotContains(t, stdout, c)
	}
	assert.Contains(t, stdout, "one\ttab\n")
	assert.Contains(t, stdout, "three\n")

	code, forged, stderr := h.run(t, "inbox", "read", "main", "2")
	require.Equal(t, 0, code, stderr)
	assert.NotContains(t, forged, "\x1b")
	assert.NotContains(t, forged, "\nfrom: forged")

	code, stdout, stderr = h.run(t, "--output", "json", "inbox", "read", "main", "1")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "a\x1b[31mb", decodeRead(t, stdout).Message.Subject)
}

func TestInboxRead_TheWrongKeyNamesTheLikelyCause(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("Hello", "the body"))
	other, recipient, err := inboxcrypt.NewIdentity()
	require.NoError(t, err)

	code, stdout, stderr := h.runWithIdentity(t, other, "inbox", "read", "main", "1")
	assert.Equal(t, 1, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "does not decrypt")
	assert.Contains(t, stderr, "key")
	assert.Contains(t, stderr, "inbox main")
	assert.Contains(t, stderr, inboxIdentityEnv)
	assert.NotContains(t, stderr, other)

	// Whichever source was used is the one named.
	keyFile := h.configDir + "/other.key"
	require.NoError(t, os.WriteFile(keyFile, inboxcrypt.FormatIdentityFile(other, recipient, keyTime), 0o600))
	code, _, stderr = h.run(t, "inbox", "read", "main", "1", "--identity", keyFile)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, keyFile)

	require.NoError(t, os.WriteFile(h.keyFile("main"), inboxcrypt.FormatIdentityFile(other, recipient, keyTime), 0o600))
	code, _, stderr = h.run(t, "inbox", "read", "main", "1")
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, h.keyFile("main"))
}

func TestInboxRead_AMissingSeqIsNotFound(t *testing.T) {
	h, _ := inboxHarness(t, quickInbox())

	code, stdout, stderr := h.run(t, "inbox", "read", "main", "1")
	assert.Equal(t, 4, code, stderr)
	assert.Empty(t, stdout)

	code, _, stderr = h.run(t, "inbox", "read", "main", "x")
	assert.Equal(t, 2, code, stderr)
}

func TestInboxWait_ReturnsAMessageAlreadyThere(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("first", "x"))
	depositMail(t, h, box, "any@example.com", rawMail("second", "x"))

	start := time.Now()
	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "wait", "main", "--wait", "30s")
	require.Equal(t, 0, code, stderr)
	assert.Less(t, time.Since(start), 10*time.Second)
	assert.Equal(t, "first", decodeRead(t, stdout).Message.Subject)
}

func TestInboxWait_ReturnsAMessageThatArrivesWhileWaiting(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMailAfter(t, h, box, 100*time.Millisecond, "any@example.com", rawMail("late", "x"))

	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "wait", "main", "--wait", "5s")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "late", decodeRead(t, stdout).Message.Subject)
}

func TestInboxWait_FiltersByTo(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "a@example.com", rawMail("for a", "x"))
	depositMail(t, h, box, "b@example.com", rawMail("for b", "x"))

	for _, to := range []string{"b@example.com", " B@Example.COM "} {
		code, stdout, stderr := h.run(t, "--output", "json", "inbox", "wait", "main", "--wait", "0", "--to", to)
		require.Equal(t, 0, code, stderr)
		assert.Equal(t, "for b", decodeRead(t, stdout).Message.Subject)
	}

	code, _, stderr := h.run(t, "inbox", "wait", "main", "--wait", "0", "--to", "nobody@example.com")
	assert.Equal(t, 9, code)
	assert.NotContains(t, stderr, "nobody")
}

func TestInboxWait_SinceSkipsOlderMail(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("old", "x"))

	code, stdout, stderr := h.run(t, "inbox", "wait", "main", "--since", "1", "--wait", "0")
	assert.Equal(t, 9, code, stderr)
	assert.Empty(t, stdout)

	depositMail(t, h, box, "any@example.com", rawMail("new", "x"))
	code, stdout, stderr = h.run(t, "--output", "json", "inbox", "wait", "main", "--since", "1", "--wait", "0")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, int64(2), decodeRead(t, stdout).Seq)
}

func TestInboxWait_NothingArrivesIsExit9(t *testing.T) {
	h, _ := inboxHarness(t, quickInbox())

	start := time.Now()
	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "wait", "main", "--wait", "300ms")
	assert.Equal(t, 9, code, stderr)
	assert.GreaterOrEqual(t, time.Since(start), 300*time.Millisecond)
	assert.Empty(t, stdout)
	requireErrorKind(t, "no_mail", stderr)
}

func TestInboxWait_ZeroChecksOnce(t *testing.T) {
	h, _ := inboxHarness(t, quickInbox())
	apiURL, requests := h.countMessageRequests(t)

	code, _, stderr := h.run(t, "--api-url", apiURL, "inbox", "wait", "main", "--wait", "0")
	assert.Equal(t, 9, code, stderr)
	assert.Equal(t, int32(1), requests.Load())
}

func TestInboxWait_ConsumeDeletesAfterPrinting(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("Hello", "x"))

	code, _, stderr := h.run(t, "inbox", "wait", "main", "--wait", "0")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, 1, messageCount(t, h), "without --consume the message stays")

	code, stdout, stderr := h.run(t, "--output", "json", "inbox", "wait", "main", "--wait", "0", "--consume")
	require.Equal(t, 0, code, stderr)
	assert.Equal(t, "Hello", decodeRead(t, stdout).Message.Subject)
	assert.Zero(t, messageCount(t, h))
}

func TestInboxWait_AFailedDeleteIsAnErrorAfterPrinting(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("Hello", "x"))
	apiURL := h.proxy(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodDelete {
			return false
		}
		w.WriteHeader(http.StatusInternalServerError)
		return true
	})

	code, stdout, stderr := h.run(t, "--api-url", apiURL, "--output", "json", "inbox", "wait", "main", "--consume")
	assert.Equal(t, 7, code)
	assert.Equal(t, "Hello", decodeRead(t, stdout).Message.Subject)
	assert.Contains(t, stderr, "could not be deleted")
}

// brokenWriter is a stdout that cannot be written to, as on a full disk.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func TestInboxWait_AMessageThatCouldNotBePrintedIsNeverConsumed(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "any@example.com", rawMail("Hello", "x"))

	for _, output := range []string{"text", "json"} {
		var stderr bytes.Buffer
		code := Execute([]string{"--output", output, "inbox", "wait", "main", "--consume"},
			strings.NewReader(""), brokenWriter{}, &stderr)
		assert.NotEqual(t, 0, code)
		assert.Contains(t, stderr.String(), "no space left")
	}
	assert.Equal(t, 1, messageCount(t, h))
}

func TestInboxWait_AMessageThatDoesNotDecryptIsNeverConsumed(t *testing.T) {
	t.Run("wrong key", func(t *testing.T) {
		h, box := inboxHarness(t, quickInbox())
		// The key is the inbox's, but this message was sealed to another.
		_, recipient, err := inboxcrypt.NewIdentity()
		require.NoError(t, err)
		sealed := sealMail(t, mailvault.Inbox{AgeRecipient: recipient}, "any@example.com", rawMail("Hello", "x"))
		h.store.DepositInbox(t, box.ID, "any@example.com", sealed)

		code, stdout, stderr := h.run(t, "inbox", "wait", "main", "--consume")
		assert.Equal(t, 1, code, stderr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "message 1 does not decrypt")
		assert.Contains(t, stderr, h.keyFile("main"))
		assert.Equal(t, 1, messageCount(t, h))
	})

	t.Run("damaged", func(t *testing.T) {
		h, box := inboxHarness(t, quickInbox())
		sealed := sealMail(t, box, "any@example.com", rawMail("Hello", "x"))
		sealed[len(sealed)-1] ^= 1
		h.store.DepositInbox(t, box.ID, "any@example.com", sealed)

		code, stdout, stderr := h.run(t, "inbox", "wait", "main", "--consume")
		assert.Equal(t, 1, code, stderr)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "does not decrypt")
		assert.Equal(t, 1, messageCount(t, h))
	})

	// It opens, but there is nothing in it that can be shown.
	t.Run("not a payload", func(t *testing.T) {
		h, box := inboxHarness(t, quickInbox())
		for _, body := range []string{"plain text", "null", `["x"]`} {
			seq := deposit(t, h, box, "any@example.com", body)
			for _, output := range []string{"text", "json"} {
				code, stdout, stderr := h.run(t, "--output", output, "inbox", "wait", "main", "--consume")
				assert.Equal(t, 1, code, stderr)
				assert.Empty(t, stdout)
			}
			require.Equal(t, 1, messageCount(t, h))
			require.NoError(t, h.client(t).DeleteInboxMessage(context.Background(), box.ID, seq))
		}
	})
}

func TestInboxWait_FailsBeforeWaitingWhenThereIsNoKey(t *testing.T) {
	h, _ := inboxHarness(t, quickInbox())
	require.NoError(t, os.Remove(h.keyFile("main")))
	apiURL, requests := h.countMessageRequests(t)

	start := time.Now()
	code, _, stderr := h.run(t, "--api-url", apiURL, "inbox", "wait", "main", "--wait", "30s")
	assert.Equal(t, 2, code, stderr)
	assert.Less(t, time.Since(start), 2*time.Second)
	assert.Zero(t, requests.Load())
}

// client is another client of the harness's account.
func (h *harness) client(t *testing.T) *mailvault.Client {
	t.Helper()
	c, err := mailvault.New(h.srv.URL, mailvault.WithAPIKey(h.store.RegistrationKey("a@example.com")))
	require.NoError(t, err)
	return c
}

func isTooManyRequests(err error) bool {
	var apiErr *mailvault.Error
	return errors.As(err, &apiErr) && apiErr.Code == mailvault.CodeTooManyRequests
}

// holdWait takes the account's only wait slot and returns once it is held.
// release gives it back.
//
// The only way to see from outside that the slot is held is to ask for it
// and be refused, so the helper probes with a wait of its own, and a probe
// can win the slot from the holder. Two things keep a refusal from meaning
// anything but "the holder has it". A probe is never cancelled: it runs
// until the server answers, and the server gives a slot back before it
// answers, so a probe that has returned holds nothing. And there is one
// probe at a time, so a probe is never refused by another probe.
func holdWait(t *testing.T, h *harness, box mailvault.Inbox) (release func()) {
	t.Helper()
	c := h.client(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		hold := mailvault.ListInboxMessagesOptions{Wait: 30 * time.Second}
		// A probe may be holding the slot.
		for {
			if _, err := c.ListInboxMessages(ctx, box.ID, hold); !isTooManyRequests(err) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	t.Cleanup(func() { cancel(); <-done })

	// The shortest wait there is: a probe that wins the slot keeps it this
	// long. So the holder gets a head start. A probe that still gets there
	// first is not wrong, only slow.
	probe := mailvault.ListInboxMessagesOptions{Wait: time.Second}
	time.Sleep(20 * time.Millisecond)
	for deadline := time.Now().Add(10 * time.Second); ; {
		_, err := c.ListInboxMessages(context.Background(), box.ID, probe)
		if isTooManyRequests(err) {
			return cancel
		}
		require.NoError(t, err)
		require.True(t, time.Now().Before(deadline), "the holder never took the wait slot")
		// The probe had the slot and has given it back. Leave it to the
		// holder, which asks again every few milliseconds.
		time.Sleep(50 * time.Millisecond)
	}
}

func TestInboxWait_RetriesTooManyRequestsInsideTheBudget(t *testing.T) {
	ic := quickInbox()
	ic.MaxWait = 30 * time.Second
	ic.MaxWaitsPerUser = 1

	t.Run("no slot is ever free", func(t *testing.T) {
		h, box := inboxHarness(t, ic)
		holdWait(t, h, box)

		code, stdout, stderr := h.run(t, "--output", "json", "inbox", "wait", "main", "--wait", "300ms")
		assert.Equal(t, 7, code, stderr)
		assert.Empty(t, stdout)
		requireErrorKind(t, mailvault.CodeTooManyRequests, stderr)
	})

	t.Run("the slot is freed and nothing arrives", func(t *testing.T) {
		h, box := inboxHarness(t, ic)
		release := holdWait(t, h, box)
		time.AfterFunc(100*time.Millisecond, release)

		code, _, stderr := h.run(t, "inbox", "wait", "main", "--wait", "2500ms")
		assert.Equal(t, 9, code, stderr)
	})

	t.Run("the slot is freed and a message arrives", func(t *testing.T) {
		h, box := inboxHarness(t, ic)
		holdWait(t, h, box)
		// It ends the other wait as well as this one.
		depositMailAfter(t, h, box, 100*time.Millisecond, "any@example.com", rawMail("Hello", "x"))

		code, _, stderr := h.run(t, "inbox", "wait", "main", "--wait", "10s")
		assert.Equal(t, 0, code, stderr)
	})
}

func TestInboxWait_DoesNotSpinWhenTheServerAnswersAtOnce(t *testing.T) {
	h, _ := inboxHarness(t, quickInbox())
	var requests atomic.Int32
	apiURL := h.proxy(t, func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/messages") {
			return false
		}
		requests.Add(1)
		_, _ = w.Write([]byte(`{"messages":[],"cursor":0}`))
		return true
	})

	code, _, stderr := h.run(t, "--api-url", apiURL, "inbox", "wait", "main", "--wait", "2500ms")
	assert.Equal(t, 9, code, stderr)
	assert.LessOrEqual(t, requests.Load(), int32(4))
	assert.GreaterOrEqual(t, requests.Load(), int32(2))
}

func TestInboxWait_LongerThanTheRequestTimeout(t *testing.T) {
	ic := quickInbox()
	ic.MaxWait = time.Second
	h, box := inboxHarness(t, ic)

	// The API counts in whole seconds, so the server holds this one for longer
	// than --wait and --timeout together.
	code, _, stderr := h.run(t, "--timeout", "200ms", "inbox", "wait", "main", "--wait", "300ms")
	assert.Equal(t, 9, code, stderr)

	depositMailAfter(t, h, box, 600*time.Millisecond, "any@example.com", rawMail("Hello", "x"))
	code, _, stderr = h.run(t, "--timeout", "200ms", "inbox", "wait", "main", "--wait", "5s")
	assert.Equal(t, 0, code, stderr)
}

func TestInboxWait_EndsWhenItsContextDoes(t *testing.T) {
	ic := quickInbox()
	ic.MaxWait = 30 * time.Second
	held, _ := inboxHarness(t, ic)              // cancelled inside a request
	between, _ := inboxHarness(t, quickInbox()) // cancelled in the pause between two

	for _, h := range []*harness{held, between} {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		g := &globals{stdin: strings.NewReader(""), stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
		root := newRootCmd(g)
		root.SetArgs([]string{"--config", h.configPath(), "inbox", "wait", "main", "--wait", "30s"})

		start := time.Now()
		err := root.ExecuteContext(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 10*time.Second)
	}
}

// An unset shell variable must not widen the filter to every address.
func TestInbox_AnEmptyToIsRefused(t *testing.T) {
	h, box := inboxHarness(t, quickInbox())
	depositMail(t, h, box, "other@example.com", rawMail("Hello", "x"))
	apiURL, requests := h.countMessageRequests(t)

	for _, to := range []string{"", " \t"} {
		for _, args := range [][]string{{"wait", "main", "--consume"}, {"messages", "main"}} {
			args = append([]string{"--api-url", apiURL, "inbox"}, append(args, "--to", to)...)
			code, stdout, stderr := h.run(t, args...)
			assert.Equal(t, 2, code, "%q: %s", args, stderr)
			assert.Empty(t, stdout)
			assert.Contains(t, stderr, "--to is empty")
		}
	}
	assert.Zero(t, requests.Load())
	assert.Equal(t, 1, messageCount(t, h))
}

func TestInbox_AKeyForAnotherInboxFailsBeforeAnyMessageRequest(t *testing.T) {
	h, _ := inboxHarness(t, quickInbox())
	other, _, err := inboxcrypt.NewIdentity()
	require.NoError(t, err)
	apiURL, requests := h.countMessageRequests(t)

	for _, args := range [][]string{{"wait", "main", "--wait", "30s"}, {"read", "main", "1"}} {
		start := time.Now()
		code, stdout, stderr := h.runWithIdentity(t, other, append([]string{"--api-url", apiURL, "inbox"}, args...)...)
		assert.Equal(t, 1, code, stderr)
		assert.Less(t, time.Since(start), 5*time.Second)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "does not belong to inbox main")
		assert.Contains(t, stderr, inboxIdentityEnv)
		assert.NotContains(t, stderr, other)
	}
	assert.Zero(t, requests.Load())
}
