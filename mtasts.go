package sender

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPolicyBytes = 64 * 1024
	maxPolicyAge   = 31557600 // one year, RFC 8461 section 3.2
)

// stsPolicy is a parsed MTA-STS policy (RFC 8461).
type stsPolicy struct {
	ID      string    `json:"id"`
	Mode    string    `json:"mode"`
	MX      []string  `json:"mx"`
	Expires time.Time `json:"expires"`
}

func (p *stsPolicy) enforce() bool { return p != nil && p.Mode == "enforce" }

// matchesMX reports whether 'host' is allowed by the policy's mx patterns.
func (p *stsPolicy) matchesMX(host string) bool {

	host = strings.ToLower(strings.TrimSuffix(host, "."))

	for _, pat := range p.MX {

		pat = strings.ToLower(pat)

		if strings.HasPrefix(pat, "*.") {
			// The wildcard matches exactly one label.
			suffix := pat[1:]
			if strings.HasSuffix(host, suffix) && !strings.Contains(strings.TrimSuffix(host, suffix), ".") && len(host) > len(suffix) {
				return true
			}
			continue
		}

		if host == pat {
			return true
		}
	}

	return false
}

func parseSTSPolicy(r io.Reader, id string, now time.Time) (*stsPolicy, error) {

	p := &stsPolicy{ID: id}
	var version string
	var max_age int64 = -1

	sc := bufio.NewScanner(io.LimitReader(r, maxPolicyBytes))

	for sc.Scan() {

		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")

		if !ok {
			continue
		}

		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)

		switch k {
		case "version":
			version = v
		case "mode":
			p.Mode = strings.ToLower(v)
		case "mx":
			p.MX = append(p.MX, v)
		case "max_age":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("Invalid max_age")
			}
			max_age = n
		}
	}

	if err := sc.Err(); err != nil {
		return nil, err
	}

	if version != "STSv1" {
		return nil, fmt.Errorf("Unsupported policy version %q", version)
	}

	switch p.Mode {
	case "enforce", "testing", "none":
	default:
		return nil, fmt.Errorf("Invalid policy mode %q", p.Mode)
	}

	if max_age < 0 {
		return nil, fmt.Errorf("Missing max_age")
	}

	if max_age > maxPolicyAge {
		max_age = maxPolicyAge
	}

	if p.Mode != "none" && len(p.MX) == 0 {
		return nil, fmt.Errorf("Policy has no mx entries")
	}

	p.Expires = now.Add(time.Duration(max_age) * time.Second)

	return p, nil
}

// stsResolver finds, fetches and caches MTA-STS policies. 'dir' is optional; when set,
// policies survive restarts (which matters because a cached policy is what defeats an
// attacker who later blocks the policy fetch).
type stsResolver struct {
	dir       string
	mu        sync.Mutex
	cache     map[string]*stsPolicy
	lookupTXT func(name string) ([]string, error)
	fetch     func(domain string) (io.ReadCloser, error)
	now       func() time.Time
}

func newSTSResolver(dir string) *stsResolver {

	r := &stsResolver{
		dir:       dir,
		cache:     make(map[string]*stsPolicy),
		lookupTXT: net.LookupTXT,
		now:       time.Now,
	}

	r.fetch = fetchPolicyHTTPS

	return r
}

func fetchPolicyHTTPS(domain string) (io.ReadCloser, error) {

	client := &http.Client{
		Timeout: 10 * time.Second,
		// Redirects are forbidden by RFC 8461 section 3.3.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	req, err := http.NewRequestWithContext(context.Background(), "GET", "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)

	if err != nil {
		return nil, err
	}

	rsp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	if rsp.StatusCode != http.StatusOK {
		rsp.Body.Close()
		return nil, fmt.Errorf("Unexpected status %d", rsp.StatusCode)
	}

	if !strings.HasPrefix(strings.ToLower(rsp.Header.Get("Content-Type")), "text/plain") {
		rsp.Body.Close()
		return nil, fmt.Errorf("Unexpected content type")
	}

	return rsp.Body, nil
}

// policy returns the policy to apply for 'domain', or nil if there is none.
func (r *stsResolver) policy(domain string) *stsPolicy {

	now := r.now()
	cached := r.load(domain, now)

	id := r.txtID(domain)

	if id == "" {
		// No (or unreachable) TXT record: a still-valid cached policy keeps applying.
		return cached
	}

	if cached != nil && cached.ID == id {
		return cached
	}

	body, err := r.fetch(domain)

	if err != nil {
		return cached
	}

	defer body.Close()

	p, err := parseSTSPolicy(body, id, now)

	if err != nil {
		return cached
	}

	r.store(domain, p)

	return p
}

func (r *stsResolver) txtID(domain string) string {

	records, err := r.lookupTXT("_mta-sts." + domain)

	if err != nil {
		return ""
	}

	var candidate string
	for _, record := range records {
		version, _, hasFields := strings.Cut(record, ";")
		if !hasFields || strings.TrimRight(version, " \t") != "v=STSv1" {
			continue
		}
		if candidate != "" {
			return ""
		}
		candidate = record
	}
	return parseSTSTXT(candidate)
}

var stsIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)
var stsExtensionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}=[\x21-\x3a\x3c\x3e-\x7e]+$`)

func parseSTSTXT(record string) string {
	parts := strings.Split(record, ";")
	var id string
	for i, part := range parts[1:] {
		field := strings.TrimLeft(part, " \t")
		if i == len(parts)-2 {
			if field == "" {
				break // Optional trailing delimiter.
			}
		} else {
			field = strings.TrimRight(field, " \t")
		}
		key, value, _ := strings.Cut(field, "=")
		switch key {
		case "id":
			if id != "" || !stsIDPattern.MatchString(value) {
				return ""
			}
			id = value
		case "v":
			return ""
		default:
			if !stsExtensionPattern.MatchString(field) {
				return ""
			}
		}
	}
	return id
}

func (r *stsResolver) path(domain string) string {
	return filepath.Join(r.dir, strings.ReplaceAll(domain, string(filepath.Separator), "_")+".json")
}

func (r *stsResolver) load(domain string, now time.Time) *stsPolicy {

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.cache[domain]

	if p == nil && r.dir != "" {

		b, err := os.ReadFile(r.path(domain))

		if err == nil {
			var disk stsPolicy
			if json.Unmarshal(b, &disk) == nil {
				p = &disk
				r.cache[domain] = p
			}
		}
	}

	if p == nil || !p.Expires.After(now) {
		return nil
	}

	return p
}

func (r *stsResolver) store(domain string, p *stsPolicy) {

	r.mu.Lock()
	defer r.mu.Unlock()

	r.cache[domain] = p

	if r.dir == "" {
		return
	}

	b, err := json.Marshal(p)

	if err != nil {
		return
	}

	if os.MkdirAll(r.dir, 0700) == nil {
		_ = os.WriteFile(r.path(domain), b, 0600)
	}
}
