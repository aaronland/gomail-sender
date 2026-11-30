package sender

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

// signedHeaders lists the headers covered by the signature. "from" appears twice so that
// the signature is invalidated if a second From header is added later ("oversigning").
var signedHeaders = []string{
	"from", "from", "to", "cc", "subject", "date", "message-id", "reply-to",
	"mime-version", "content-type", "content-transfer-encoding",
}

type header struct {
	name string // as written
	raw  string // name, colon, value, including any folding, without the trailing CRLF
}

// dkimSign returns 'msg' with a DKIM-Signature header (rsa-sha256, relaxed/relaxed) prepended.
func dkimSign(msg []byte, domain string, selector string, key *rsa.PrivateKey, now time.Time) ([]byte, error) {

	msg = normalizeCRLF(msg)

	head, body, ok := bytes.Cut(msg, []byte("\r\n\r\n"))

	if !ok {
		return nil, fmt.Errorf("Message has no header/body separator")
	}

	headers := parseHeaders(string(head))

	if err := validateFrom(headers, domain); err != nil {
		return nil, err
	}

	bodyHash := sha256.Sum256(relaxedBody(body))

	// Select the instances to sign, last instance first as per RFC 6376 section 5.4.2.

	used := make([]bool, len(headers))
	var h_names []string
	var hash_input strings.Builder

	for _, name := range signedHeaders {

		idx := -1

		for i := len(headers) - 1; i >= 0; i-- {
			if !used[i] && strings.EqualFold(headers[i].name, name) {
				idx = i
				break
			}
		}

		if idx == -1 {
			// Listing an absent From asserts that it stays absent (oversigning).
			if name == "from" {
				h_names = append(h_names, name)
			}
			continue
		}

		used[idx] = true
		h_names = append(h_names, name)
		hash_input.WriteString(relaxedHeader(headers[idx].raw))
		hash_input.WriteString("\r\n")
	}

	sig := fmt.Sprintf("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s; t=%d; h=%s; bh=%s; b=",
		domain, selector, now.Unix(), strings.Join(h_names, ":"), base64.StdEncoding.EncodeToString(bodyHash[:]))

	hash_input.WriteString(relaxedHeader(sig))

	digest := sha256.Sum256([]byte(hash_input.String()))

	raw_sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])

	if err != nil {
		return nil, fmt.Errorf("Failed to sign message, %w", err)
	}

	sig += foldBase64(base64.StdEncoding.EncodeToString(raw_sig))

	var out bytes.Buffer
	out.WriteString(sig)
	out.WriteString("\r\n")
	out.Write(msg)

	return out.Bytes(), nil
}

func validateFrom(headers []header, domain string) error {
	var from *mail.Address
	for _, h := range headers {
		if !strings.EqualFold(h.name, "From") {
			continue
		}
		if from != nil {
			return fmt.Errorf("message has multiple From headers")
		}
		_, value, ok := strings.Cut(h.raw, ":")
		if !ok {
			return fmt.Errorf("malformed From header")
		}
		var err error
		from, err = mail.ParseAddress(strings.ReplaceAll(value, "\r\n", ""))
		if err != nil {
			return fmt.Errorf("invalid From header: %w", err)
		}
	}
	if from == nil {
		return fmt.Errorf("message has no From header")
	}
	at := strings.LastIndexByte(from.Address, '@')
	if at < 0 || !strings.EqualFold(from.Address[at+1:], domain) {
		return fmt.Errorf("From header address must be in the DKIM domain (%s) for DMARC alignment", domain)
	}
	return nil
}

func normalizeCRLF(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
}

func parseHeaders(s string) []header {

	var headers []header

	for _, line := range strings.Split(s, "\r\n") {

		if line == "" {
			continue
		}

		if (line[0] == ' ' || line[0] == '\t') && len(headers) > 0 {
			headers[len(headers)-1].raw += "\r\n" + line
			continue
		}

		name, _, _ := strings.Cut(line, ":")
		headers = append(headers, header{name: strings.TrimSpace(name), raw: line})
	}

	return headers
}

func isWSP(r rune) bool {
	return r == ' ' || r == '\t'
}

// relaxedHeader implements the "relaxed" header canonicalization (RFC 6376 section 3.4.2)
// without the trailing CRLF.
func relaxedHeader(raw string) string {

	name, value, _ := strings.Cut(raw, ":")

	value = strings.ReplaceAll(value, "\r\n", "")
	value = strings.Join(strings.FieldsFunc(value, isWSP), " ")

	return strings.ToLower(strings.TrimSpace(name)) + ":" + value
}

// relaxedBody implements the "relaxed" body canonicalization (RFC 6376 section 3.4.4).
func relaxedBody(body []byte) []byte {

	lines := strings.Split(string(body), "\r\n")

	for i, line := range lines {
		var canonical strings.Builder
		space := false
		for j := 0; j < len(line); j++ {
			b := line[j]
			if b == ' ' || b == '\t' {
				space = true
				continue
			}
			if space {
				canonical.WriteByte(' ')
				space = false
			}
			canonical.WriteByte(b)
		}
		lines[i] = canonical.String()
	}

	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	if len(lines) == 0 {
		return nil
	}

	return []byte(strings.Join(lines, "\r\n") + "\r\n")
}

// foldBase64 wraps 's' so that no line exceeds 72 characters.
func foldBase64(s string) string {

	var b strings.Builder

	for len(s) > 0 {

		n := 70

		if n > len(s) {
			n = len(s)
		}

		b.WriteString(s[:n])
		s = s[n:]

		if len(s) > 0 {
			b.WriteString("\r\n\t")
		}
	}

	return b.String()
}
