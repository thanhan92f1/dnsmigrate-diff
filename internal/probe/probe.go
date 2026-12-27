// Package probe sends non-recursive queries straight to authoritative servers,
// over UDP with a TCP fallback, with a per-server rate limit.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Server is one address of one nameserver in a group.
type Server struct {
	// Host is the name or address the user gave.
	Host string `json:"host"`
	// Addr is the ip:port that is queried.
	Addr string `json:"address"`
}

// Label is a human readable identifier for the server.
func (s Server) Label() string {
	h, _, err := net.SplitHostPort(s.Addr)
	if err == nil && (h == s.Host || s.Addr == s.Host) {
		return s.Addr
	}
	return s.Host + " (" + s.Addr + ")"
}

// SplitSpec splits "host", "host:port", "[v6]:port" or a bare IPv6 address
// into host and port (default 53).
func SplitSpec(spec string) (host, port string, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", errors.New("empty server")
	}
	if ip := net.ParseIP(spec); ip != nil {
		return spec, "53", nil
	}
	if strings.HasPrefix(spec, "[") || strings.Count(spec, ":") == 1 {
		host, port, err = net.SplitHostPort(spec)
		if err != nil {
			return "", "", fmt.Errorf("server %q: %w", spec, err)
		}
		if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("server %q: invalid port", spec)
		}
		return host, port, nil
	}
	if strings.Contains(spec, ":") {
		return "", "", fmt.Errorf("server %q: cannot parse", spec)
	}
	return spec, "53", nil
}

// LookupFunc resolves a host name to addresses.
type LookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// Family selects which address families are used for nameserver host names.
type Family string

// Address family choices.
const (
	FamilyV4   Family = "4"
	FamilyV6   Family = "6"
	FamilyBoth Family = "both"
)

// Resolve expands server specs into servers. Literal addresses are used as
// given; host names are resolved with lookup and filtered by family.
func Resolve(ctx context.Context, specs []string, family Family, lookup LookupFunc) ([]Server, error) {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	var out []Server
	seen := map[string]bool{}
	add := func(s Server) {
		if !seen[s.Addr] {
			seen[s.Addr] = true
			out = append(out, s)
		}
	}
	for _, spec := range specs {
		host, port, err := SplitSpec(spec)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); ip != nil {
			add(Server{Host: host, Addr: net.JoinHostPort(ip.String(), port)})
			continue
		}
		addrs, err := lookup(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		n := 0
		for _, a := range addrs {
			v4 := a.IP.To4() != nil
			if (family == FamilyV4 && !v4) || (family == FamilyV6 && v4) {
				continue
			}
			n++
			add(Server{Host: strings.TrimSuffix(host, "."), Addr: net.JoinHostPort(a.IP.String(), port)})
		}
		if n == 0 {
			return nil, fmt.Errorf("resolve %s: no IPv%s address", host, family)
		}
	}
	return out, nil
}

// State classifies a response.
type State int

// Response states.
const (
	// StateData means records of the queried type exist at the name.
	StateData State = iota
	// StateCNAME means the name is an alias and no records of the queried type exist.
	StateCNAME
	// StateNoData means the name exists but has no records of the type.
	StateNoData
	// StateNXDomain means the name does not exist.
	StateNXDomain
	// StateReferral means the name is at or below a zone cut (delegation).
	StateReferral
	// StateError means the query failed (timeout, REFUSED, SERVFAIL, ...).
	StateError
)

// Response is the classified answer of one server to one question.
type Response struct {
	State State
	Rcode int
	// AA is the authoritative answer bit.
	AA bool
	// Records holds the records of the queried type owned by the queried name.
	Records []dns.RR
	// CNAME is the alias record at the queried name, if any (for non-CNAME queries).
	CNAME *dns.CNAME
	// Referral holds the NS records of a delegation.
	Referral []dns.RR
	// Signed is true when an RRSIG covering the queried type was returned.
	Signed bool
	// TCP is true when the answer came over TCP.
	TCP bool
	Err error
}

// Classify turns a reply into a Response for the question (name, qtype).
func Classify(r *dns.Msg, name string, qtype uint16) Response {
	resp := Response{Rcode: r.Rcode, AA: r.Authoritative}
	qn := dns.CanonicalName(name)
	if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		resp.State = StateError
		resp.Err = fmt.Errorf("rcode %s", dns.RcodeToString[r.Rcode])
		return resp
	}
	// An NXDOMAIN reply can still carry the CNAME at the queried name when the
	// alias target does not exist (RFC 6604), so the answer is read first.
	for _, rr := range r.Answer {
		if dns.CanonicalName(rr.Header().Name) != qn {
			continue
		}
		t := rr.Header().Rrtype
		switch {
		case t == qtype:
			resp.Records = append(resp.Records, rr)
		case t == dns.TypeCNAME:
			if c, ok := rr.(*dns.CNAME); ok {
				resp.CNAME = c
			}
		case t == dns.TypeRRSIG:
			if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == qtype {
				resp.Signed = true
			}
		}
	}
	switch {
	case len(resp.Records) > 0:
		resp.State = StateData
		return resp
	case resp.CNAME != nil:
		resp.State = StateCNAME
		return resp
	case r.Rcode == dns.RcodeNameError:
		resp.State = StateNXDomain
		return resp
	}
	if !r.Authoritative {
		for _, rr := range r.Ns {
			if ns, ok := rr.(*dns.NS); ok {
				resp.Referral = append(resp.Referral, ns)
			}
		}
		if len(resp.Referral) > 0 {
			resp.State = StateReferral
			return resp
		}
	}
	resp.State = StateNoData
	return resp
}

// Client queries authoritative servers.
type Client struct {
	Timeout time.Duration
	// Retries is the number of extra UDP attempts after a UDP failure.
	Retries int
	// Rate is the maximum number of queries per second sent to one server
	// address (0 = unlimited).
	Rate float64
	// UDPSize is the advertised EDNS0 buffer size.
	UDPSize uint16

	mu       sync.Mutex
	limiters map[string]*limiter
	count    int64
}

// Queries returns the number of DNS messages sent so far.
func (c *Client) Queries() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

func (c *Client) limiter(addr string) *limiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.limiters == nil {
		c.limiters = map[string]*limiter{}
	}
	l, ok := c.limiters[addr]
	if !ok {
		var iv time.Duration
		if c.Rate > 0 {
			iv = time.Duration(float64(time.Second) / c.Rate)
		}
		l = &limiter{interval: iv}
		c.limiters[addr] = l
	}
	return l
}

func (c *Client) exchange(ctx context.Context, network string, m *dns.Msg, addr string) (*dns.Msg, error) {
	if err := c.limiter(addr).wait(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.count++
	c.mu.Unlock()
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	size := c.UDPSize
	if size == 0 {
		size = 1232
	}
	cl := &dns.Client{Net: network, Timeout: timeout, UDPSize: size}
	r, _, err := cl.ExchangeContext(ctx, m, addr)
	return r, err
}

// Query sends a non-recursive question to srv. It uses UDP first and falls
// back to TCP when the answer is truncated or every UDP attempt failed.
// When dnssec is true the DO bit is set.
func (c *Client) Query(ctx context.Context, srv Server, name string, qtype uint16, dnssec bool) Response {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	size := c.UDPSize
	if size == 0 {
		size = 1232
	}
	m.SetEdns0(size, dnssec)

	var r *dns.Msg
	var err error
	for attempt := 0; attempt <= c.Retries; attempt++ {
		r, err = c.exchange(ctx, "udp", m, srv.Addr)
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	tcp := false
	if ctx.Err() == nil && (err != nil || r == nil || r.Truncated) {
		tcp = true
		tr, terr := c.exchange(ctx, "tcp", m, srv.Addr)
		if terr == nil {
			r, err = tr, nil
		} else if err == nil {
			// UDP gave a truncated answer but TCP failed: report the TCP failure.
			err = fmt.Errorf("truncated over UDP, TCP failed: %w", terr)
		} else {
			err = fmt.Errorf("udp: %w; tcp: %w", err, terr)
		}
	}
	if err != nil {
		return Response{State: StateError, Err: err, TCP: tcp}
	}
	resp := Classify(r, name, qtype)
	resp.TCP = tcp
	return resp
}

// LookupDS asks a recursive resolver (host:port) for the DS RRset of zone. An
// empty result with a nil error means the parent publishes no DS.
func (c *Client) LookupDS(ctx context.Context, resolver, zone string) ([]*dns.DS, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.CanonicalName(zone), dns.TypeDS)
	m.RecursionDesired = true
	m.SetEdns0(1232, true)
	r, err := c.exchange(ctx, "udp", m, resolver)
	if err == nil && r.Truncated {
		r, err = c.exchange(ctx, "tcp", m, resolver)
	}
	if err != nil {
		return nil, fmt.Errorf("DS lookup via %s: %w", resolver, err)
	}
	switch r.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return nil, fmt.Errorf("DS lookup via %s: rcode %s", resolver, dns.RcodeToString[r.Rcode])
	}
	var out []*dns.DS
	for _, rr := range r.Answer {
		if ds, ok := rr.(*dns.DS); ok && dns.CanonicalName(ds.Hdr.Name) == dns.CanonicalName(zone) {
			out = append(out, ds)
		}
	}
	return out, nil
}

type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func (l *limiter) wait(ctx context.Context) error {
	if l.interval <= 0 {
		return ctx.Err()
	}
	l.mu.Lock()
	now := time.Now()
	t := l.next
	if t.Before(now) {
		t = now
	}
	l.next = t.Add(l.interval)
	l.mu.Unlock()
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
