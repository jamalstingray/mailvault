package daemon

import (
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mailvault/mailvault/internal/testpg"
	"github.com/mailvault/mailvault/pkg/mailvault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

// txtServer is a DNS server that knows TXT records and nothing else, so that
// a test can publish a record and take it down again the way an operator
// does in a DNS panel. Every other question is answered "no such name".
type txtServer struct {
	conn net.PacketConn

	mu      sync.Mutex
	records map[string][]string
}

func startTXTServer(t *testing.T) *txtServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &txtServer{conn: conn, records: map[string][]string{}}
	t.Cleanup(func() { _ = conn.Close() })
	go s.serve()
	return s
}

func (s *txtServer) addr() string { return s.conn.LocalAddr().String() }

// publish replaces the TXT records at name. With no values the name stops
// existing.
func (s *txtServer) publish(name string, values ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[strings.ToLower(name)+"."] = values
}

func (s *txtServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			return // closed: the test is over
		}
		if reply, ok := s.answer(buf[:n]); ok {
			_, _ = s.conn.WriteTo(reply, from)
		}
	}
}

func (s *txtServer) answer(query []byte) ([]byte, bool) {
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil {
		return nil, false
	}
	q, err := p.Question()
	if err != nil {
		return nil, false
	}

	s.mu.Lock()
	values := s.records[strings.ToLower(q.Name.String())]
	s.mu.Unlock()

	reply := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: header.ID, Response: true, Authoritative: true,
			RecursionDesired: header.RecursionDesired, RecursionAvailable: true,
		},
		Questions: []dnsmessage.Question{q},
	}
	switch {
	case len(values) == 0:
		reply.RCode = dnsmessage.RCodeNameError
	case q.Type == dnsmessage.TypeTXT:
		for _, v := range values {
			reply.Answers = append(reply.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 0},
				Body:   &dnsmessage.TXTResource{TXT: []string{v}},
			})
		}
	}
	packed, err := reply.Pack()
	return packed, err == nil
}

// rcpt offers one recipient to the daemon and returns its reply: nil for a
// recipient it takes.
func rcpt(t *testing.T, addr, to string) error {
	t.Helper()
	c, err := smtp.Dial(addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.Hello("client.test"))
	require.NoError(t, c.Mail("sender@remote.test", nil))
	return c.Rcpt(to, nil)
}

func domainRow(t *testing.T, pool *pgxpool.Pool, id string) (status string, missing, contested bool) {
	t.Helper()
	require.NoError(t, pool.QueryRow(t.Context(),
		`SELECT verification_status::text, txt_missing_since IS NOT NULL, contested_until IS NOT NULL
		 FROM domains WHERE id = $1`, id).Scan(&status, &missing, &contested))
	return status, missing, contested
}

// TestEndToEndDomainContest is MV-29 as one run of the real daemon: Postgres,
// DNS over the wire, the API through the CLI, and SMTP. One account holds
// example.test and takes its record down; a second account claims the name.
//
// It pins the three things the policy promises. A record that goes missing
// takes nothing away by itself. A second account that proves its own record
// gets a contest, during which the domain's mail goes to nobody and the
// holder can end it by putting the record back. And when a contest runs out
// with the record still missing, the second account gets the domain and
// nothing that was the first one's.
func TestEndToEndDomainContest(t *testing.T) {
	if testing.Short() {
		t.Skip("requires docker")
	}
	const (
		domain  = "example.test"
		txtName = "_mailvault." + domain
		mailbox = "hello@" + domain
		window  = 5 * time.Second
	)

	dns := startTXTServer(t)
	pool, dsn := testpg.Start(t)
	cfg := migrationConfig(dsn)
	cfg.VerifyDNSResolver = dns.addr()
	cfg.DomainRecheckInterval = time.Second
	cfg.DomainContestWindow = window
	d, _ := startDaemon(t, cfg)
	apiURL := "http://" + d.httpLn.Addr().String()
	smtpAddr := d.smtpLn.Addr().String()
	newCLIConfigDir(t)

	// Two accounts, each driving the CLI with its own key.
	account := func(email string) func(args ...string) (int, string, string) {
		client, err := mailvault.New(apiURL)
		require.NoError(t, err)
		_, key, err := client.Register(t.Context(), email, "")
		require.NoError(t, err)
		return func(args ...string) (int, string, string) {
			return runCLI(append([]string{"--api-url", apiURL, "--api-key", key}, args...)...)
		}
	}
	holder, rival := account("holder@elsewhere.test"), account("rival@elsewhere.test")

	claim := func(run func(...string) (int, string, string)) (id, record string) {
		code, stdout, stderr := run("--output", "json", "domain", "add", domain)
		require.Equal(t, 0, code, stderr)
		var out struct {
			ID  string
			DNS struct {
				TXTValue string `json:"txt_value"`
			}
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &out))
		return out.ID, out.DNS.TXTValue
	}
	holderID, holderRecord := claim(holder)
	rivalID, rivalRecord := claim(rival)

	// The holder proves the domain and receives mail at it.
	dns.publish(txtName, holderRecord)
	code, _, stderr := holder("domain", "verify", domain)
	require.Equal(t, 0, code, stderr)
	code, _, stderr = holder("addr", "add", mailbox, "--to", "me@elsewhere.test")
	require.Equal(t, 0, code, stderr)
	require.NoError(t, rcpt(t, smtpAddr, mailbox))

	// A claim with no record of its own gets nowhere, and one whose record
	// sits beside the holder's is refused: DNS vouches for the holder.
	code, _, _ = rival("domain", "verify", domain)
	require.Equal(t, 8, code, "the rival's record is not published")
	dns.publish(txtName, holderRecord, rivalRecord)
	code, _, _ = rival("domain", "verify", domain)
	require.Equal(t, 5, code, "the holder's record stands")

	// The holder takes its record down. The server notices by itself, and
	// that alone changes nothing: the domain is the holder's and its mail
	// arrives.
	dns.publish(txtName)
	require.Eventually(t, func() bool {
		_, missing, _ := domainRow(t, pool, holderID)
		return missing
	}, 10*time.Second, 50*time.Millisecond, "the recheck job must notice the missing record")
	status, _, contested := domainRow(t, pool, holderID)
	require.Equal(t, "verified", status)
	require.False(t, contested)
	require.NoError(t, rcpt(t, smtpAddr, mailbox))
	code, stdout, stderr := holder("domain", "show", domain)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "has not been found since")
	assert.Contains(t, stdout, holderRecord)

	// The rival publishes its record: a contest. It is told to wait, and
	// meanwhile the domain's mail goes to nobody.
	dns.publish(txtName, rivalRecord)
	code, _, stderr = rival("domain", "verify", domain)
	require.Equal(t, 11, code, stderr)
	assert.Contains(t, stderr, "verify again after")

	var reply *smtp.SMTPError
	require.ErrorAs(t, rcpt(t, smtpAddr, mailbox), &reply)
	assert.Equal(t, 451, reply.Code)
	assert.Equal(t, smtp.EnhancedCode{4, 7, 1}, reply.EnhancedCode)
	code, _, stderr = holder("domain", "show", domain)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stderr, "No mail is being delivered")

	// The holder puts its record back and the contest is over.
	dns.publish(txtName, holderRecord, rivalRecord)
	code, _, stderr = holder("domain", "verify", domain)
	require.Equal(t, 0, code, stderr)
	status, missing, contested := domainRow(t, pool, holderID)
	require.Equal(t, "verified", status, "restored within the window")
	require.False(t, missing)
	require.False(t, contested)
	require.NoError(t, rcpt(t, smtpAddr, mailbox))
	code, _, _ = rival("domain", "verify", domain)
	require.Equal(t, 5, code)

	// It takes the record down again and this time does not come back. The
	// rival asks once; when the window ends the server settles it without
	// being asked again.
	//
	// Whoever controls the zone can put anything beside the record. Values
	// that only look like one, with bytes no token has and a database would
	// refuse, must not keep the contest from being settled.
	dns.publish(txtName, rivalRecord, "mailvault-verify=\xff\xfe", "mailvault-verify=a\x00b", "mailvault-verify=")
	code, _, stderr = rival("domain", "verify", domain)
	require.Equal(t, 11, code, stderr)
	status, _, _ = domainRow(t, pool, rivalID)
	require.Equal(t, "pending", status, "nothing is the rival's before the window ends")

	require.Eventually(t, func() bool {
		status, _, _ := domainRow(t, pool, rivalID)
		return status == "verified"
	}, window+10*time.Second, 100*time.Millisecond, "the recheck job must settle the contest")
	status, _, _ = domainRow(t, pool, holderID)
	assert.Equal(t, "superseded", status)

	// The rival has the name and nothing that was built on it: the holder's
	// address is still the holder's, and no longer receives.
	require.ErrorAs(t, rcpt(t, smtpAddr, mailbox), &reply)
	assert.Equal(t, 550, reply.Code, "the new holder has no such address")
	code, stdout, stderr = rival("--output", "json", "addr", "list")
	require.Equal(t, 0, code, stderr)
	assert.JSONEq(t, "[]", stdout)
	code, stdout, stderr = holder("addr", "list")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, mailbox)
	code, stdout, stderr = holder("domain", "show", domain)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "superseded")
	assert.Contains(t, stderr, "Another account now holds "+domain)
}
