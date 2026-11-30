// Package direct implements a `gomail.Sender` that delivers mail straight to the recipient's
// MX hosts, DKIM-signing every message. It is registered as the "direct" scheme (and so is
// available to the messaging agent as "email-direct"). See docs/email/README.md for the
// trade-offs against running a local MTA such as Postfix.
package sender

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aaronland/gomail/v2"
)

func init() {
	MustRegisterSender(context.Background(), "direct", NewDirectSender)
}

// DirectSender delivers DKIM-signed messages directly to recipient MX hosts over TLS.
type DirectSender struct {
	gomail.Sender
	helo     string
	from     string
	domain   string
	selector string
	key      *rsa.PrivateKey

	// Overridable for tests.
	lookupMX   func(domain string) ([]string, error)
	port       string
	rootCAs    *x509.CertPool
	retryDelay time.Duration
	sts        *stsResolver // nil disables MTA-STS
	now        func() time.Time
}

// NewDirectSender returns a new `DirectSender` configured by 'uri' which is expected to take
// the form of:
//
//	direct://?helo={HOSTNAME}&from={ADDRESS}&dkim-domain={DOMAIN}&dkim-selector={SELECTOR}&dkim-key={PATH}
//
// where 'helo' is the fully-qualified host name (with matching PTR record) announced in EHLO,
// 'from' is the only envelope sender that will be accepted, and 'dkim-key' is the path to a
// PEM-encoded RSA private key (at least 2048 bits). These are required. Optional: 'mta-sts=false'
// disables MTA-STS, and 'mta-sts-cache={DIR}' persists fetched policies across restarts.
func NewDirectSender(ctx context.Context, uri string) (gomail.Sender, error) {

	u, err := url.Parse(uri)

	if err != nil {
		return nil, fmt.Errorf("Failed to parse URI, %w", err)
	}

	q := u.Query()

	helo := q.Get("helo")
	from := q.Get("from")
	domain := q.Get("dkim-domain")
	selector := q.Get("dkim-selector")
	key_path := q.Get("dkim-key")

	for k, v := range map[string]string{"helo": helo, "from": from, "dkim-domain": domain, "dkim-selector": selector, "dkim-key": key_path} {
		if v == "" {
			return nil, fmt.Errorf("Missing '%s' parameter", k)
		}
	}

	addr, err := mail.ParseAddress(from)

	if err != nil {
		return nil, fmt.Errorf("Invalid 'from' parameter, %w", err)
	}

	if !strings.HasSuffix(strings.ToLower(addr.Address), "@"+strings.ToLower(domain)) {
		return nil, fmt.Errorf("'from' address must be in the DKIM domain (%s) for DMARC alignment", domain)
	}

	key, err := loadKey(key_path)

	if err != nil {
		return nil, err
	}

	s := &DirectSender{
		helo:       helo,
		from:       addr.Address,
		domain:     domain,
		selector:   selector,
		key:        key,
		lookupMX:   lookupMX,
		port:       "25",
		retryDelay: 3 * time.Second,
		now:        time.Now,
	}

	if q.Get("mta-sts") != "false" {
		s.sts = newSTSResolver(q.Get("mta-sts-cache"))
	}

	return s, nil
}

func loadKey(path string) (*rsa.PrivateKey, error) {

	b, err := os.ReadFile(path)

	if err != nil {
		return nil, fmt.Errorf("Failed to read DKIM key, %w", err)
	}

	block, _ := pem.Decode(b)

	if block == nil {
		return nil, fmt.Errorf("DKIM key is not PEM encoded")
	}

	var key *rsa.PrivateKey

	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsa_key, ok := k.(*rsa.PrivateKey)

		if !ok {
			return nil, fmt.Errorf("DKIM key is not an RSA key")
		}

		key = rsa_key
	} else {
		return nil, fmt.Errorf("Failed to parse DKIM key")
	}

	if key.N.BitLen() < 2048 {
		return nil, fmt.Errorf("DKIM key must be at least 2048 bits")
	}

	return key, nil
}

func lookupMX(domain string) ([]string, error) {

	records, err := net.LookupMX(domain)

	if err != nil {
		var dns_err *net.DNSError

		// A domain with no MX records is delivered to its address records (RFC 5321 5.1).
		if errors.As(err, &dns_err) && dns_err.IsNotFound {
			return []string{domain}, nil
		}

		return nil, err
	}

	sort.SliceStable(records, func(i, j int) bool { return records[i].Pref < records[j].Pref })

	var hosts []string

	for _, r := range records {

		host := strings.TrimSuffix(r.Host, ".")

		// A null MX ("MX 0 .") means the domain does not accept mail.
		if host == "" {
			return nil, &permanentError{fmt.Errorf("%s does not accept mail (null MX)", domain)}
		}

		hosts = append(hosts, host)
	}

	if len(hosts) == 0 {
		return []string{domain}, nil
	}

	return hosts, nil
}

type permanentError struct{ error }

func (e *permanentError) Unwrap() error { return e.error }

// Send signs 'msg' and delivers it to the MX hosts of each recipient domain.
func (s *DirectSender) Send(from string, to []string, msg io.WriterTo) error {

	addr, err := mail.ParseAddress(from)

	if err != nil || !strings.EqualFold(addr.Address, s.from) {
		return fmt.Errorf("Refusing to send as %q", from)
	}

	if len(to) == 0 {
		return fmt.Errorf("No recipients")
	}

	var buf bytes.Buffer

	_, err = msg.WriteTo(&buf)

	if err != nil {
		return fmt.Errorf("Failed to render message, %w", err)
	}

	signed, err := dkimSign(buf.Bytes(), s.domain, s.selector, s.key, s.now())

	if err != nil {
		return err
	}

	by_domain := make(map[string][]string)

	for _, r := range to {

		ra, err := mail.ParseAddress(r)

		if err != nil {
			return fmt.Errorf("Invalid recipient %q, %w", r, err)
		}

		i := strings.LastIndex(ra.Address, "@")
		d := strings.ToLower(ra.Address[i+1:])

		by_domain[d] = append(by_domain[d], ra.Address)
	}

	var errs []error

	for d, rcpts := range by_domain {

		err := s.deliverDomain(d, s.from, rcpts, signed)

		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d, err))
		}
	}

	return errors.Join(errs...)
}

// deliverDomain tries each MX host in preference order and, if every attempt failed
// temporarily, retries the whole list once after a short delay.
func (s *DirectSender) deliverDomain(domain string, from string, rcpts []string, data []byte) error {

	hosts, err := s.lookupMX(domain)

	if err != nil {
		return err
	}

	if s.sts != nil {

		policy := s.sts.policy(domain)

		if policy.enforce() {

			var allowed []string

			for _, h := range hosts {
				if policy.matchesMX(h) {
					allowed = append(allowed, h)
				}
			}

			if len(allowed) == 0 {
				return fmt.Errorf("No MX host for %s is permitted by its MTA-STS policy", domain)
			}

			hosts = allowed
		}
	}

	var last error

	for attempt := 0; attempt < 2; attempt++ {

		if attempt > 0 {
			time.Sleep(s.retryDelay)
		}

		for _, host := range hosts {

			err := s.deliverHost(host, from, rcpts, data)

			if err == nil {
				return nil
			}

			var perm *permanentError

			if errors.As(err, &perm) {
				return err
			}

			last = err
		}
	}

	return last
}

func (s *DirectSender) deliverHost(host string, from string, rcpts []string, data []byte) error {

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, s.port), 15*time.Second)

	if err != nil {
		return err
	}

	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))

	c, err := smtp.NewClient(conn, host)

	if err != nil {
		return err
	}

	defer c.Close()

	if err := c.Hello(s.helo); err != nil {
		return classify(err)
	}

	if ok, _ := c.Extension("STARTTLS"); !ok {
		return fmt.Errorf("%s does not offer STARTTLS", host)
	}

	err = c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: s.rootCAs})

	if err != nil {
		return fmt.Errorf("TLS to %s failed, %w", host, err)
	}

	if err := c.Mail(from); err != nil {
		return classify(err)
	}

	for _, r := range rcpts {

		if err := c.Rcpt(r); err != nil {
			return classify(err)
		}
	}

	w, err := c.Data()

	if err != nil {
		return classify(err)
	}

	if _, err := w.Write(data); err != nil {
		return err
	}

	if err := w.Close(); err != nil {
		return classify(err)
	}

	return c.Quit()
}

// classify marks 5xx replies as permanent so that they are not retried.
func classify(err error) error {

	var tp *textproto.Error

	if errors.As(err, &tp) && tp.Code >= 500 {
		return &permanentError{err}
	}

	return err
}
