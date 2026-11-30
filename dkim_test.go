package sender

import "testing"

func TestRelaxedBodyRFC6376(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"RFC example", " C\r\nD \t E\r\n\r\n\r\n", " C\r\nD E\r\n"},
		{"indentation and blank line", "\t  one \t\r\n\t \r\n\ttwo", " one\r\n\r\n two\r\n"},
		{"empty", "\r\n \t\r\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(relaxedBody([]byte(tc.body))); got != tc.want {
				t.Fatalf("canonical body = %q; want %q", got, tc.want)
			}
		})
	}
}

func TestSigningFromAlignment(t *testing.T) {
	for _, tc := range []struct {
		name string
		head string
		ok   bool
	}{
		{"aligned and folded", "From: Sender\r\n\t<mail@EXAMPLE.COM>", true},
		{"missing", "Sender: auth@example.com", false},
		{"unaligned despite Sender", "Sender: auth@example.com\r\nFrom: mail@example.net", false},
		{"multiple fields", "From: a@example.com\r\nFrom: b@example.com", false},
		{"multiple addresses", "From: a@example.com, b@example.net", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFrom(parseHeaders(tc.head), "example.com")
			if (err == nil) != tc.ok {
				t.Fatalf("validateFrom returned %v; want success = %v", err, tc.ok)
			}
		})
	}
}
