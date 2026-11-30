package sender

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

type fakeServer struct {
	listener  net.Listener
	pool      *x509.CertPool
	starttls  bool
	reject    string // reply to RCPT, if set
	rcptReply func(string) string
	dropQuit  bool
	data      chan []byte
}

func newFakeServer(t *testing.T, starttls bool, reject string, configure ...func(*fakeServer)) *fakeServer {

	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)

	if err != nil {
		t.Fatal(err)
	}

	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tls_cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	l, err := net.Listen("tcp", "127.0.0.1:0")

	if err != nil {
		t.Fatal(err)
	}

	s := &fakeServer{listener: l, pool: pool, starttls: starttls, reject: reject, data: make(chan []byte, 4)}
	for _, configureServer := range configure {
		configureServer(s)
	}

	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			conn, err := l.Accept()

			if err != nil {
				return
			}

			go s.serve(conn, &tls.Config{Certificates: []tls.Certificate{tls_cert}})
		}
	}()

	return s
}

func (s *fakeServer) port() string {
	_, p, _ := net.SplitHostPort(s.listener.Addr().String())
	return p
}

func (s *fakeServer) serve(conn net.Conn, cfg *tls.Config) {

	defer conn.Close()

	r := textproto.NewReader(bufio.NewReader(conn))
	w := func(line string) { conn.Write([]byte(line + "\r\n")) }

	w("220 localhost ready")

	for {
		line, err := r.ReadLine()

		if err != nil {
			return
		}

		cmd := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			w("250-localhost")
			if s.starttls {
				w("250-STARTTLS")
			}
			w("250 8BITMIME")
		case cmd == "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(conn, cfg)
			if tc.Handshake() != nil {
				return
			}
			conn = tc
			r = textproto.NewReader(bufio.NewReader(tc))
			w = func(line string) { tc.Write([]byte(line + "\r\n")) }
		case strings.HasPrefix(cmd, "MAIL"):
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT"):
			reply := s.reject
			if s.rcptReply != nil {
				reply = s.rcptReply(line)
			}
			if reply == "" {
				reply = "250 ok"
			}
			w(reply)
		case cmd == "DATA":
			w("354 go")
			b, _ := r.ReadDotBytes()
			s.data <- b
			w("250 queued")
		case cmd == "QUIT":
			if !s.dropQuit {
				w("221 bye")
			}
			return
		default:
			w("250 ok")
		}
	}
}

func newTestSender(t *testing.T, srv *fakeServer) (*DirectSender, *rsa.PrivateKey) {

	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)

	if err != nil {
		t.Fatal(err)
	}

	return &DirectSender{
		helo:       "mail.example.com",
		from:       "auth@example.com",
		domain:     "example.com",
		selector:   "s1",
		key:        key,
		lookupMX:   func(string) ([]string, error) { return []string{"localhost"}, nil },
		port:       srv.port(),
		rootCAs:    srv.pool,
		retryDelay: time.Millisecond,
		now:        time.Now,
	}, key
}

type msgWriter string

func (m msgWriter) WriteTo(w io.Writer) (int64, error) {
	n, err := w.Write([]byte(m))
	return int64(n), err
}

const testMessage = "From: auth@example.com\nTo: user@example.net\nSubject: Hello\nDate: Mon, 01 Jan 2024 00:00:00 +0000\nMessage-ID: <1@example.com>\nContent-Type: text/html\n\n<p>Your   code is 123456</p>\n\n"

func TestSendSignsAndDelivers(t *testing.T) {

	srv := newFakeServer(t, true, "")
	s, key := newTestSender(t, srv)

	err := s.Send("auth@example.com", []string{"user@example.net"}, msgWriter(testMessage))

	if err != nil {
		t.Fatal(err)
	}

	// ReadDotBytes converts line endings to LF.
	got := normalizeCRLF(<-srv.data)

	verifySignature(t, got, &key.PublicKey)
}

func TestSendRefusesTLSDowngrade(t *testing.T) {

	srv := newFakeServer(t, false, "")
	s, _ := newTestSender(t, srv)

	err := s.Send("auth@example.com", []string{"user@example.net"}, msgWriter(testMessage))

	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS error, got %v", err)
	}
}

func TestSendRejectsUntrustedCertificate(t *testing.T) {

	srv := newFakeServer(t, true, "")
	s, _ := newTestSender(t, srv)
	s.rootCAs = x509.NewCertPool()

	err := s.Send("auth@example.com", []string{"user@example.net"}, msgWriter(testMessage))

	if err == nil {
		t.Fatal("expected certificate error")
	}
}

func TestSendRefusesOtherSender(t *testing.T) {

	srv := newFakeServer(t, true, "")
	s, _ := newTestSender(t, srv)

	err := s.Send("attacker@example.com", []string{"user@example.net"}, msgWriter(testMessage))

	if err == nil {
		t.Fatal("expected refusal")
	}
}

func TestPermanentFailureIsNotRetried(t *testing.T) {

	srv := newFakeServer(t, true, "550 no such user")
	s, _ := newTestSender(t, srv)

	err := s.Send("auth@example.com", []string{"user@example.net"}, msgWriter(testMessage))

	var perm *permanentError

	if err == nil || !errors.As(err, &perm) {
		t.Fatalf("expected permanent error, got %v", err)
	}
}

func TestSendIgnoresQuitFailureAfterAcceptance(t *testing.T) {
	srv := newFakeServer(t, true, "", func(s *fakeServer) {
		s.dropQuit = true
	})
	s, _ := newTestSender(t, srv)
	if err := s.Send("auth@example.com", []string{"user@example.net"}, msgWriter(testMessage)); err != nil {
		t.Fatal(err)
	}
	if got := len(srv.data); got != 1 {
		t.Fatalf("DATA transactions = %d; want 1", got)
	}
}

func TestSendHandlesIndividualRecipientFailures(t *testing.T) {
	for _, tc := range []struct {
		name        string
		reply       string
		wantRetries int
	}{
		{"permanent", "550 no such user", 0},
		{"temporary", "450 mailbox unavailable", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commands := make(chan string, 8)
			srv := newFakeServer(t, true, "", func(s *fakeServer) {
				s.rcptReply = func(line string) string {
					commands <- line
					if strings.Contains(line, "blocked@example.net") {
						return tc.reply
					}
					return ""
				}
			})
			s, _ := newTestSender(t, srv)
			err := s.Send("auth@example.com", []string{"blocked@example.net", "user@example.net"}, msgWriter(testMessage))
			if err == nil || !strings.Contains(err.Error(), "blocked@example.net") || !strings.Contains(err.Error(), tc.reply[:3]) {
				t.Fatalf("expected failure for blocked recipient, got %v", err)
			}
			if got := len(srv.data); got != 1 {
				t.Fatalf("DATA transactions = %d; want 1", got)
			}
			var blocked, accepted int
			for len(commands) > 0 {
				cmd := <-commands
				switch {
				case strings.Contains(cmd, "blocked@example.net"):
					blocked++
				case strings.Contains(cmd, "user@example.net"):
					accepted++
				}
			}
			if blocked != 1+tc.wantRetries || accepted != 1 {
				t.Fatalf("RCPT attempts: blocked = %d, accepted = %d", blocked, accepted)
			}
		})
	}
}

// verifySignature checks the bh= and b= values of the DKIM-Signature header in 'msg'.
func verifySignature(t *testing.T, msg []byte, pub *rsa.PublicKey) {

	t.Helper()

	head, body, _ := bytes.Cut(msg, []byte("\r\n\r\n"))
	headers := parseHeaders(string(head))

	if len(headers) == 0 || !strings.EqualFold(headers[0].name, "DKIM-Signature") {
		t.Fatal("no DKIM-Signature header first")
	}

	sig := headers[0].raw
	tags := map[string]string{}

	for _, part := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(sig[len("DKIM-Signature:"):], "\r\n", ""), "\t", ""), ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		tags[k] = strings.ReplaceAll(v, " ", "")
	}

	if tags["d"] != "example.com" || tags["s"] != "s1" || tags["a"] != "rsa-sha256" {
		t.Fatalf("unexpected tags %v", tags)
	}

	if !strings.HasPrefix(tags["h"], "from:from:") {
		t.Fatalf("From not oversigned: %s", tags["h"])
	}

	bh := sha256.Sum256(relaxedBody(body))

	if base64.StdEncoding.EncodeToString(bh[:]) != tags["bh"] {
		t.Fatal("body hash mismatch")
	}

	var in strings.Builder

	used := map[int]bool{}

	for _, name := range strings.Split(tags["h"], ":") {
		for i := len(headers) - 1; i > 0; i-- {
			if !used[i] && strings.EqualFold(headers[i].name, name) {
				used[i] = true
				in.WriteString(relaxedHeader(headers[i].raw) + "\r\n")
				break
			}
		}
	}

	b := tags["b"]
	empty := sig[:strings.LastIndex(sig, "b=")+2]
	in.WriteString(relaxedHeader(empty))

	raw, err := base64.StdEncoding.DecodeString(b)

	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256([]byte(in.String()))

	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], raw); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}
