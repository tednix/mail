package mail

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
	"reflect"
	"testing"
	"time"
)

const (
	testPort    = 587
	testSSLPort = 465
)

var (
	testConn    = &net.TCPConn{}
	testTLSConn = tls.Client(testConn, &tls.Config{InsecureSkipVerify: true})
	testConfig  = &tls.Config{InsecureSkipVerify: true}
	testAuth    = smtp.PlainAuth("", testUser, testPwd, testHost)
)

func TestDialer(t *testing.T) {
	d := NewDialer(testHost, testPort, "user", "pwd")
	testSendMail(t, d, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerSSL(t *testing.T) {
	d := NewDialer(testHost, testSSLPort, "user", "pwd")
	testSendMail(t, d, []string{
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerConfig(t *testing.T) {
	d := NewDialer(testHost, testPort, "user", "pwd")
	d.LocalName = "test"
	d.TLSConfig = testConfig
	testSendMail(t, d, []string{
		"Hello test",
		"Extension STARTTLS",
		"StartTLS",
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerSSLConfig(t *testing.T) {
	d := NewDialer(testHost, testSSLPort, "user", "pwd")
	d.LocalName = "test"
	d.TLSConfig = testConfig
	testSendMail(t, d, []string{
		"Hello test",
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerNoStartTLS(t *testing.T) {
	d := NewDialer(testHost, testPort, "user", "pwd")
	d.StartTLSPolicy = NoStartTLS
	testSendMail(t, d, []string{
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerOpportunisticStartTLS(t *testing.T) {
	d := NewDialer(testHost, testPort, "user", "pwd")
	d.StartTLSPolicy = OpportunisticStartTLS
	testSendMail(t, d, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})

	if OpportunisticStartTLS != 0 {
		t.Errorf("OpportunisticStartTLS: expected 0, got %d",
			OpportunisticStartTLS)
	}
}

func TestDialerOpportunisticStartTLSUnsupported(t *testing.T) {
	d := NewDialer(testHost, testPort, "user", "pwd")
	d.StartTLSPolicy = OpportunisticStartTLS
	testSendMailStartTLSUnsupported(t, d, []string{
		"Extension STARTTLS",
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerMandatoryStartTLS(t *testing.T) {
	d := NewDialer(testHost, testPort, "user", "pwd")
	d.StartTLSPolicy = MandatoryStartTLS
	testSendMail(t, d, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Extension AUTH",
		"Auth",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerMandatoryStartTLSUnsupported(t *testing.T) {
	d := NewDialer(testHost, testPort, "user", "pwd")
	d.StartTLSPolicy = MandatoryStartTLS

	testClient := &mockClient{
		t:        t,
		addr:     addr(d.Host, d.Port),
		config:   d.TLSConfig,
		startTLS: false,
		timeout:  true,
	}

	err := doTestSendMail(t, d, testClient, []string{
		"Extension STARTTLS",
	})

	if _, ok := err.(StartTLSUnsupportedError); !ok {
		t.Errorf("expected StartTLSUnsupportedError, but got: %s",
			reflect.TypeOf(err).Name())
	}

	expected := "gomail: MandatoryStartTLS required, " +
		"but SMTP server does not support STARTTLS"
	if err.Error() != expected {
		t.Errorf("expected %s, but got: %s", expected, err)
	}
}

func TestDialerNoAuth(t *testing.T) {
	d := &Dialer{
		Host: testHost,
		Port: testPort,
	}
	testSendMail(t, d, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerTimeout(t *testing.T) {
	d := &Dialer{
		Host:         testHost,
		Port:         testPort,
		RetryFailure: true,
	}
	testSendMailTimeout(t, d, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
		"Close",
	})
}

func TestDialerTimeoutNoRetry(t *testing.T) {
	d := &Dialer{
		Host:         testHost,
		Port:         testPort,
		RetryFailure: false,
	}
	testClient := &mockClient{
		t:        t,
		addr:     addr(d.Host, d.Port),
		config:   d.TLSConfig,
		startTLS: true,
		timeout:  true,
	}

	err := doTestSendMail(t, d, testClient, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Quit",
	})

	if err.Error() != "gomail: could not send email 1: EOF" {
		t.Error("expected to have got EOF, but got:", err)
	}
}

// The server refuses one of the two recipients for good. With
// SkipRefusedRecipients, the mail is sent to the other recipient, and the
// error lists the refused one.
func TestDialerSkipsRefusedRecipient(t *testing.T) {
	for _, refused := range []string{testTo1, testTo2} {
		reply := &textproto.Error{Code: 550, Msg: "Mailbox not found"}
		d := &Dialer{Host: testHost, Port: testPort, SkipRefusedRecipients: true}

		err := sendMailWithRefusals(t, d, map[string]error{refused: reply}, []string{
			"Extension STARTTLS",
			"StartTLS",
			"Mail " + testFrom,
			"Rcpt " + testTo1,
			"Rcpt " + testTo2,
			"Data",
			"Write message",
			"Close writer",
			"Quit",
		})

		// errors.As finds the error in the SendError that the send returns.
		var got *RefusedRecipientsError
		if !errors.As(err, &got) {
			t.Fatalf("refused %s: expected a *RefusedRecipientsError, but got: %v", refused, err)
		}
		want := []RefusedRecipient{{Address: refused, Err: reply}}
		if !reflect.DeepEqual(got.Refused, want) {
			t.Errorf("refused %s: the error lists %v, want %v", refused, got.Refused, want)
		}
		// The reply is printed by Go, and Go has changed how it prints
		// it, so the test does not spell that part out.
		wantText := "gomail: could not send email 1: gomail: the mail was sent, " +
			"but the server refused these recipients: " + refused + " (" + reply.Error() + ")"
		if err.Error() != wantText {
			t.Errorf("refused %s: the error text is %q, want %q", refused, err.Error(), wantText)
		}
	}
}

// A reply of the server that arrives wrapped in another error is still read
// as a reply. The refused recipient is left out, and the error holds the
// reply itself.
func TestDialerSkipsRecipientRefusedWithAWrappedReply(t *testing.T) {
	reply := &textproto.Error{Code: 550, Msg: "Mailbox not found"}
	wrapped := fmt.Errorf("rcpt failed: %w", reply)
	d := &Dialer{Host: testHost, Port: testPort, SkipRefusedRecipients: true}

	err := sendMailWithRefusals(t, d, map[string]error{testTo2: wrapped}, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
	})

	var got *RefusedRecipientsError
	if !errors.As(err, &got) {
		t.Fatalf("expected a *RefusedRecipientsError, but got: %v", err)
	}
	want := []RefusedRecipient{{Address: testTo2, Err: reply}}
	if !reflect.DeepEqual(got.Refused, want) {
		t.Errorf("the error lists %v, want %v", got.Refused, want)
	}
}

// Without SkipRefusedRecipients, the send stops at the first refused
// recipient, as it always did. Nobody gets the mail.
func TestDialerStopsAtRefusedRecipientByDefault(t *testing.T) {
	reply := &textproto.Error{Code: 550, Msg: "Mailbox not found"}
	d := &Dialer{Host: testHost, Port: testPort}

	err := sendMailWithRefusals(t, d, map[string]error{testTo1: reply}, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Quit",
	})

	if cause := sendErrorCause(t, err); cause != reply {
		t.Errorf("expected the reply of the server, but got: %v", cause)
	}
}

// The server refuses every recipient, so there is nobody to send to. The
// send returns the reply to the first recipient, with and without
// SkipRefusedRecipients. Only the commands differ: without it, the send
// stops at the first recipient and does not ask about the second.
func TestDialerSendsNothingWhenEveryRecipientIsRefused(t *testing.T) {
	first := &textproto.Error{Code: 551, Msg: "Recipient unknown"}
	second := &textproto.Error{Code: 550, Msg: "Mailbox not found"}

	for _, skip := range []bool{true, false} {
		d := &Dialer{Host: testHost, Port: testPort, SkipRefusedRecipients: skip}
		want := []string{
			"Extension STARTTLS",
			"StartTLS",
			"Mail " + testFrom,
			"Rcpt " + testTo1,
		}
		if skip {
			want = append(want, "Rcpt "+testTo2)
		}
		want = append(want, "Quit")

		err := sendMailWithRefusals(t, d, map[string]error{testTo1: first, testTo2: second}, want)

		if cause := sendErrorCause(t, err); cause != first {
			t.Errorf("SkipRefusedRecipients %v: expected the reply to the first recipient, but got: %v", skip, cause)
		}
	}
}

// A recipient refused with a temporary reply stops the send even with
// SkipRefusedRecipients. Nothing is sent, so the caller can send the whole
// mail again without anybody getting it twice. This is also so when another
// recipient was refused for good before it.
func TestDialerStopsAtTemporarilyRefusedRecipient(t *testing.T) {
	forGood := &textproto.Error{Code: 550, Msg: "Mailbox not found"}
	forNow := &textproto.Error{Code: 450, Msg: "Mailbox busy"}

	for name, rcptErrors := range map[string]map[string]error{
		"the other recipient is accepted":         {testTo2: forNow},
		"the other recipient is refused for good": {testTo1: forGood, testTo2: forNow},
	} {
		d := &Dialer{Host: testHost, Port: testPort, SkipRefusedRecipients: true}

		err := sendMailWithRefusals(t, d, rcptErrors, []string{
			"Extension STARTTLS",
			"StartTLS",
			"Mail " + testFrom,
			"Rcpt " + testTo1,
			"Rcpt " + testTo2,
			"Quit",
		})

		if cause := sendErrorCause(t, err); cause != forNow {
			t.Errorf("%s: expected the temporary reply of the server, but got: %v", name, cause)
		}
	}
}

// A RCPT command that fails without a reply of the server, here because the
// connection is lost, stops the send even with SkipRefusedRecipients. Only a
// reply of the server can refuse a recipient.
func TestDialerStopsWhenRcptFailsWithoutAReply(t *testing.T) {
	d := &Dialer{Host: testHost, Port: testPort, SkipRefusedRecipients: true}

	err := sendMailWithRefusals(t, d, map[string]error{testTo1: io.EOF}, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Quit",
	})

	if cause := sendErrorCause(t, err); cause != io.EOF {
		t.Errorf("expected EOF, but got: %v", cause)
	}
}

// One recipient is refused for good, and then the server does not take the
// mail: it refuses the DATA command, or it rejects the body. Nobody got the
// mail, so the send must return that failure. It must not say that the mail
// was sent.
func TestDialerReportsAMailTheServerDoesNotTakeAfterARefusedRecipient(t *testing.T) {
	refusal := &textproto.Error{Code: 550, Msg: "Mailbox not found"}
	rejection := &textproto.Error{Code: 554, Msg: "Rejected as spam"}
	untilData := []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
	}

	for name, test := range map[string]struct {
		client mockClient
		want   []string
	}{
		"the server refuses the DATA command": {
			client: mockClient{dataErr: rejection},
			want:   append(append([]string(nil), untilData...), "Quit"),
		},
		"the server rejects the body": {
			client: mockClient{bodyErr: rejection},
			want:   append(append([]string(nil), untilData...), "Write message", "Close writer", "Quit"),
		},
	} {
		d := &Dialer{Host: testHost, Port: testPort, SkipRefusedRecipients: true}
		client := test.client
		client.rcptErrors = map[string]error{testTo2: refusal}

		err := sendMailWithClient(t, d, &client, test.want, getTestMessage())

		if cause := sendErrorCause(t, err); cause != rejection {
			t.Errorf("%s: expected the reply that did not take the mail, but got: %v", name, cause)
		}
	}
}

// In a batch of two messages, the first one has a refused recipient. It is
// sent to the other recipient. The send stops there with the error for the
// first message, and the second message is not sent.
func TestDialerStopsABatchAfterAMailWithARefusedRecipient(t *testing.T) {
	reply := &textproto.Error{Code: 550, Msg: "Mailbox not found"}
	d := &Dialer{Host: testHost, Port: testPort, SkipRefusedRecipients: true}
	client := &mockClient{rcptErrors: map[string]error{testTo2: reply}}

	err := sendMailWithClient(t, d, client, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
	}, getTestMessage(), getTestMessage())

	sendErr, ok := err.(*SendError)
	if !ok {
		t.Fatalf("expected a *SendError, but got: %v", err)
	}
	if sendErr.Index != 0 {
		t.Errorf("the error is for message %d, want the first one", sendErr.Index+1)
	}
	if _, ok := sendErr.Cause.(*RefusedRecipientsError); !ok {
		t.Errorf("expected a *RefusedRecipientsError, but got: %v", sendErr.Cause)
	}
}

// The connection is lost at the MAIL command, so the dialer connects again
// and sends the mail on the new connection. SkipRefusedRecipients still
// applies there: the refused recipient is left out and the other one gets
// the mail.
func TestDialerSkipsRefusedRecipientAfterConnectingAgain(t *testing.T) {
	reply := &textproto.Error{Code: 550, Msg: "Mailbox not found"}
	d := &Dialer{Host: testHost, Port: testPort, RetryFailure: true, SkipRefusedRecipients: true}
	client := &mockClient{timeout: true, rcptErrors: map[string]error{testTo2: reply}}

	err := sendMailWithClient(t, d, client, []string{
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Extension STARTTLS",
		"StartTLS",
		"Mail " + testFrom,
		"Rcpt " + testTo1,
		"Rcpt " + testTo2,
		"Data",
		"Write message",
		"Close writer",
		"Quit",
	}, getTestMessage())

	var got *RefusedRecipientsError
	if !errors.As(err, &got) {
		t.Fatalf("expected a *RefusedRecipientsError, but got: %v", err)
	}
	want := []RefusedRecipient{{Address: testTo2, Err: reply}}
	if !reflect.DeepEqual(got.Refused, want) {
		t.Errorf("the error lists %v, want %v", got.Refused, want)
	}
}

// sendMailWithRefusals sends the test message to a server that answers RCPT
// with the given errors. It checks that the client gave exactly the commands
// in want, and returns the error of the send.
func sendMailWithRefusals(t *testing.T, d *Dialer, rcptErrors map[string]error, want []string) error {
	return sendMailWithClient(t, d, &mockClient{rcptErrors: rcptErrors}, want, getTestMessage())
}

// sendMailWithClient sends the messages to a server that behaves as client
// says. The test sets only the fields of client that make the server fail.
// It checks that the client gave exactly the commands in want, and returns
// the error of the send.
func sendMailWithClient(t *testing.T, d *Dialer, client *mockClient, want []string, msgs ...*Message) error {
	client.t = t
	client.addr = addr(d.Host, d.Port)
	client.config = d.TLSConfig
	client.startTLS = true

	err := doTestSendMessages(t, d, client, want, msgs...)
	if client.i != len(want) {
		t.Errorf("the client stopped before %q", want[client.i])
	}
	return err
}

// sendErrorCause returns the cause of err, which must be a *SendError.
func sendErrorCause(t *testing.T, err error) error {
	sendErr, ok := err.(*SendError)
	if !ok {
		t.Fatalf("expected a *SendError, but got: %v", err)
	}
	return sendErr.Cause
}

type mockClient struct {
	t        *testing.T
	i        int
	want     []string
	addr     string
	config   *tls.Config
	startTLS bool
	timeout  bool
	// rcptErrors holds the error that Rcpt returns for an address. Rcpt
	// accepts an address that is not in it.
	rcptErrors map[string]error
	// dataErr is the error that Data returns. Data succeeds when it is nil.
	dataErr error
	// bodyErr is the error that the server answers the body of the mail
	// with. The writer of Data returns it from Close. The server takes the
	// mail when it is nil.
	bodyErr error
}

func (c *mockClient) Hello(localName string) error {
	c.do("Hello " + localName)
	return nil
}

func (c *mockClient) Extension(ext string) (bool, string) {
	c.do("Extension " + ext)
	ok := true
	if ext == "STARTTLS" {
		ok = c.startTLS
	}
	return ok, ""
}

func (c *mockClient) StartTLS(config *tls.Config) error {
	assertConfig(c.t, config, c.config)
	c.do("StartTLS")
	return nil
}

func (c *mockClient) Auth(a smtp.Auth) error {
	if !reflect.DeepEqual(a, testAuth) {
		c.t.Errorf("Invalid auth, got %#v, want %#v", a, testAuth)
	}
	c.do("Auth")
	return nil
}

func (c *mockClient) Mail(from string) error {
	c.do("Mail " + from)
	if c.timeout {
		c.timeout = false
		return io.EOF
	}
	return nil
}

func (c *mockClient) Rcpt(to string) error {
	c.do("Rcpt " + to)
	return c.rcptErrors[to]
}

func (c *mockClient) Data() (io.WriteCloser, error) {
	c.do("Data")
	if c.dataErr != nil {
		return nil, c.dataErr
	}
	return &mockWriter{c: c, want: testMsg}, nil
}

func (c *mockClient) Quit() error {
	c.do("Quit")
	return nil
}

func (c *mockClient) Close() error {
	c.do("Close")
	return nil
}

func (c *mockClient) do(cmd string) {
	if c.i >= len(c.want) {
		c.t.Fatalf("Invalid command %q", cmd)
	}

	if cmd != c.want[c.i] {
		c.t.Fatalf("Invalid command, got %q, want %q", cmd, c.want[c.i])
	}
	c.i++
}

type mockWriter struct {
	want string
	c    *mockClient
	buf  bytes.Buffer
}

func (w *mockWriter) Write(p []byte) (int, error) {
	if w.buf.Len() == 0 {
		w.c.do("Write message")
	}
	w.buf.Write(p)
	return len(p), nil
}

func (w *mockWriter) Close() error {
	compareBodies(w.c.t, w.buf.String(), w.want)
	w.c.do("Close writer")
	return w.c.bodyErr
}

func testSendMail(t *testing.T, d *Dialer, want []string) {
	testClient := &mockClient{
		t:        t,
		addr:     addr(d.Host, d.Port),
		config:   d.TLSConfig,
		startTLS: true,
		timeout:  false,
	}

	if err := doTestSendMail(t, d, testClient, want); err != nil {
		t.Error(err)
	}
}

func testSendMailStartTLSUnsupported(t *testing.T, d *Dialer, want []string) {
	testClient := &mockClient{
		t:        t,
		addr:     addr(d.Host, d.Port),
		config:   d.TLSConfig,
		startTLS: false,
		timeout:  false,
	}

	if err := doTestSendMail(t, d, testClient, want); err != nil {
		t.Error(err)
	}
}

func testSendMailTimeout(t *testing.T, d *Dialer, want []string) {
	testClient := &mockClient{
		t:        t,
		addr:     addr(d.Host, d.Port),
		config:   d.TLSConfig,
		startTLS: true,
		timeout:  true,
	}

	if err := doTestSendMail(t, d, testClient, want); err != nil {
		t.Error(err)
	}
}

func doTestSendMail(t *testing.T, d *Dialer, testClient *mockClient, want []string) error {
	return doTestSendMessages(t, d, testClient, want, getTestMessage())
}

// doTestSendMessages does the same as doTestSendMail for the given messages.
func doTestSendMessages(t *testing.T, d *Dialer, testClient *mockClient, want []string, msgs ...*Message) error {
	testClient.want = want

	NetDialTimeout = func(network, address string, d time.Duration) (net.Conn, error) {
		if network != "tcp" {
			t.Errorf("Invalid network, got %q, want tcp", network)
		}
		if address != testClient.addr {
			t.Errorf("Invalid address, got %q, want %q",
				address, testClient.addr)
		}
		return testConn, nil
	}

	tlsClient = func(conn net.Conn, config *tls.Config) *tls.Conn {
		if conn != testConn {
			t.Errorf("Invalid conn, got %#v, want %#v", conn, testConn)
		}
		assertConfig(t, config, testClient.config)
		return testTLSConn
	}

	smtpNewClient = func(conn net.Conn, host string) (smtpClient, error) {
		if host != testHost {
			t.Errorf("Invalid host, got %q, want %q", host, testHost)
		}
		return testClient, nil
	}

	return d.DialAndSend(msgs...)
}

func assertConfig(t *testing.T, got, want *tls.Config) {
	if want == nil {
		want = &tls.Config{ServerName: testHost}
	}
	if got.ServerName != want.ServerName {
		t.Errorf("Invalid field ServerName in config, got %q, want %q", got.ServerName, want.ServerName)
	}
	if got.InsecureSkipVerify != want.InsecureSkipVerify {
		t.Errorf("Invalid field InsecureSkipVerify in config, got %v, want %v", got.InsecureSkipVerify, want.InsecureSkipVerify)
	}
}
