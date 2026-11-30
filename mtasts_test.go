package sender

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

const enforcePolicy = "version: STSv1\r\nmode: enforce\r\nmx: mail.example.net\r\nmx: *.mx.example.net\r\nmax_age: 86400\r\n"

func TestParseSTSPolicy(t *testing.T) {

	p, err := parseSTSPolicy(strings.NewReader(enforcePolicy), "1", time.Now())

	if err != nil || !p.enforce() {
		t.Fatalf("%v %v", p, err)
	}

	for _, bad := range []string{
		"version: STSv2\nmode: enforce\nmx: a\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmx: a\n",
		"version: STSv1\nmode: bogus\nmx: a\nmax_age: 1\n",
	} {
		if _, err := parseSTSPolicy(strings.NewReader(bad), "1", time.Now()); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestMatchesMX(t *testing.T) {

	p, _ := parseSTSPolicy(strings.NewReader(enforcePolicy), "1", time.Now())

	for host, want := range map[string]bool{
		"mail.example.net":    true,
		"MAIL.example.net.":   true,
		"a.mx.example.net":    true,
		"a.b.mx.example.net":  false,
		"mx.example.net":      false,
		"evil.example.org":    false,
		"mail.example.net.ev": false,
	} {
		if p.matchesMX(host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
}

func newTestResolver(id string, body string, fetches *int) *stsResolver {

	r := newSTSResolver("")

	r.lookupTXT = func(string) ([]string, error) {
		if id == "" {
			return nil, fmt.Errorf("none")
		}
		return []string{"v=STSv1; id=" + id}, nil
	}

	r.fetch = func(string) (io.ReadCloser, error) {
		*fetches++
		return io.NopCloser(strings.NewReader(body)), nil
	}

	return r
}

func TestResolverCachesAndKeepsPolicyWithoutTXT(t *testing.T) {

	var fetches int

	r := newTestResolver("1", enforcePolicy, &fetches)

	if !r.policy("example.net").enforce() || !r.policy("example.net").enforce() || fetches != 1 {
		t.Fatalf("expected a single fetch, got %d", fetches)
	}

	// An attacker removing the TXT record must not disable a cached policy.
	r.lookupTXT = func(string) ([]string, error) { return nil, fmt.Errorf("none") }

	if !r.policy("example.net").enforce() {
		t.Fatal("cached policy dropped")
	}
}

func TestResolverValidatesTXT(t *testing.T) {
	for _, tc := range []struct {
		name    string
		records []string
		want    string
	}{
		{"single candidate", []string{"unrelated=value", "v=STSv1; ext=ok; id=New2;"}, "New2"},
		{"two candidates", []string{"v=STSv1; id=2", "v=STSv1; id=3"}, "1"},
		{"malformed second candidate", []string{"v=STSv1; id=2", "v=STSv1; id=?"}, "1"},
		{"version not first", []string{"id=2; v=STSv1;"}, "1"},
		{"duplicate ID", []string{"v=STSv1; id=2; id=3"}, "1"},
		{"invalid ID", []string{"v=STSv1; id=invalid-id"}, "1"},
		{"invalid extension", []string{"v=STSv1; id=2; ext=bad value"}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fetches int
			r := newTestResolver("1", enforcePolicy, &fetches)
			r.policy("example.net")
			r.lookupTXT = func(string) ([]string, error) { return tc.records, nil }
			policy := r.policy("example.net")
			if !policy.enforce() || policy.ID != tc.want {
				t.Fatalf("expected enforce policy %q, got %+v", tc.want, policy)
			}
			if tc.want == "1" && fetches != 1 {
				t.Fatalf("invalid discovery triggered a fetch: %d total fetches", fetches)
			}
		})
	}
}

func TestResolverFetchFailureKeepsCache(t *testing.T) {

	var fetches int

	r := newTestResolver("1", enforcePolicy, &fetches)
	r.policy("example.net")

	r.lookupTXT = func(string) ([]string, error) { return []string{"v=STSv1; id=2"}, nil }
	r.fetch = func(string) (io.ReadCloser, error) { return nil, fmt.Errorf("blocked") }

	if !r.policy("example.net").enforce() {
		t.Fatal("cached policy dropped on fetch failure")
	}
}

func TestResolverNoPolicy(t *testing.T) {

	var fetches int

	if newTestResolver("", enforcePolicy, &fetches).policy("example.net") != nil {
		t.Fatal("expected nil")
	}
}

func TestResolverPersists(t *testing.T) {

	var fetches int
	dir := t.TempDir()

	r := newTestResolver("1", enforcePolicy, &fetches)
	r.dir = dir
	r.policy("example.net")

	r2 := newSTSResolver(dir)
	r2.lookupTXT = func(string) ([]string, error) { return nil, fmt.Errorf("none") }

	if !r2.policy("example.net").enforce() {
		t.Fatal("policy not persisted")
	}
}

func TestSendEnforcesSTSMX(t *testing.T) {

	srv := newFakeServer(t, true, "")
	s, _ := newTestSender(t, srv)

	var fetches int

	s.sts = newTestResolver("1", "version: STSv1\nmode: enforce\nmx: other.example.net\nmax_age: 60\n", &fetches)

	err := s.Send("auth@example.com", []string{"user@example.net"}, msgWriter(testMessage))

	if err == nil || !strings.Contains(err.Error(), "MTA-STS") {
		t.Fatalf("expected MTA-STS refusal, got %v", err)
	}

	s.sts = newTestResolver("2", "version: STSv1\nmode: testing\nmx: other.example.net\nmax_age: 60\n", &fetches)

	if err := s.Send("auth@example.com", []string{"user@example.net"}, msgWriter(testMessage)); err != nil {
		t.Fatalf("testing mode must not block: %v", err)
	}
}
