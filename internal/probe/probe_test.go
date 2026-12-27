package probe

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/thanhan92f1/dnsmigrate-diff/internal/dnstest"
)

const zone = `$ORIGIN example.com.
$TTL 300
@     IN SOA ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 300
@     IN NS  ns1.example.com.
big   IN A 192.0.2.1
big   IN A 192.0.2.2
big   IN A 192.0.2.3
big   IN A 192.0.2.4
big   IN A 192.0.2.5
alias IN CNAME big.example.com.
`

func TestSplitSpec(t *testing.T) {
	tests := []struct {
		in, host, port string
		err            bool
	}{
		{"ns1.example.net", "ns1.example.net", "53", false},
		{"ns1.example.net:5353", "ns1.example.net", "5353", false},
		{"192.0.2.1", "192.0.2.1", "53", false},
		{"192.0.2.1:53", "192.0.2.1", "53", false},
		{"2001:db8::53", "2001:db8::53", "53", false},
		{"[2001:db8::53]:5300", "2001:db8::53", "5300", false},
		{" ns.example.net ", "ns.example.net", "53", false},
		{"", "", "", true},
		{"host:0", "", "", true},
		{"host:99999", "", "", true},
		{"host:abc", "", "", true},
		{"a:b:c", "", "", true},
	}
	for _, tc := range tests {
		host, port, err := SplitSpec(tc.in)
		if (err != nil) != tc.err {
			t.Errorf("SplitSpec(%q) err = %v, want error %v", tc.in, err, tc.err)
			continue
		}
		if host != tc.host || port != tc.port {
			t.Errorf("SplitSpec(%q) = %q %q, want %q %q", tc.in, host, port, tc.host, tc.port)
		}
	}
}

func fakeLookup(m map[string][]string) LookupFunc {
	return func(_ context.Context, host string) ([]net.IPAddr, error) {
		ips, ok := m[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []net.IPAddr
		for _, s := range ips {
			out = append(out, net.IPAddr{IP: net.ParseIP(s)})
		}
		return out, nil
	}
}

func TestResolve(t *testing.T) {
	lookup := fakeLookup(map[string][]string{
		"ns1.example.net": {"192.0.2.1", "2001:db8::1"},
		"ns2.example.net": {"192.0.2.1"},
		"v6.example.net":  {"2001:db8::6"},
	})
	ctx := context.Background()
	got, err := Resolve(ctx, []string{"ns1.example.net", "ns2.example.net", "198.51.100.7:5353"}, FamilyV4, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Addr != "192.0.2.1:53" || got[1].Addr != "198.51.100.7:5353" {
		t.Fatalf("got %+v (duplicate address must collapse)", got)
	}
	if got[0].Label() != "ns1.example.net (192.0.2.1:53)" || got[1].Label() != "198.51.100.7:5353" {
		t.Fatalf("labels %q %q", got[0].Label(), got[1].Label())
	}

	got, err = Resolve(ctx, []string{"ns1.example.net"}, FamilyBoth, lookup)
	if err != nil || len(got) != 2 || got[1].Addr != "[2001:db8::1]:53" {
		t.Fatalf("both: %+v %v", got, err)
	}
	got, err = Resolve(ctx, []string{"ns1.example.net"}, FamilyV6, lookup)
	if err != nil || len(got) != 1 || got[0].Addr != "[2001:db8::1]:53" {
		t.Fatalf("v6: %+v %v", got, err)
	}
	if _, err := Resolve(ctx, []string{"v6.example.net"}, FamilyV4, lookup); err == nil {
		t.Fatal("expected error for host without IPv4")
	}
	if _, err := Resolve(ctx, []string{"missing.example.net"}, FamilyV4, lookup); err == nil {
		t.Fatal("expected lookup error")
	}
	if _, err := Resolve(ctx, []string{"bad:port:spec"}, FamilyV4, lookup); err == nil {
		t.Fatal("expected spec error")
	}
}

func msg(t *testing.T, rcode int, aa bool, answer, ns []string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.Rcode = rcode
	m.Authoritative = aa
	for _, s := range answer {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	for _, s := range ns {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		m.Ns = append(m.Ns, rr)
	}
	return m
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name  string
		m     *dns.Msg
		qtype uint16
		want  State
		n     int
	}{
		{"data", msg(t, dns.RcodeSuccess, true, []string{"www.example.com. 60 IN A 192.0.2.1"}, nil), dns.TypeA, StateData, 1},
		{"owner case-insensitive", msg(t, dns.RcodeSuccess, true, []string{"WWW.example.com. 60 IN A 192.0.2.1"}, nil), dns.TypeA, StateData, 1},
		{"chased CNAME", msg(t, dns.RcodeSuccess, true, []string{
			"www.example.com. 60 IN CNAME web.example.com.", "web.example.com. 60 IN A 192.0.2.1"}, nil), dns.TypeA, StateCNAME, 0},
		{"CNAME to nonexistent target", msg(t, dns.RcodeNameError, true, []string{
			"www.example.com. 60 IN CNAME gone.example.com."}, nil), dns.TypeA, StateCNAME, 0},
		{"nodata", msg(t, dns.RcodeSuccess, true, nil, []string{
			"example.com. 60 IN SOA ns1.example.com. h.example.com. 1 2 3 4 5"}), dns.TypeA, StateNoData, 0},
		{"nxdomain", msg(t, dns.RcodeNameError, true, nil, nil), dns.TypeA, StateNXDomain, 0},
		{"referral", msg(t, dns.RcodeSuccess, false, nil, []string{"www.example.com. 60 IN NS ns.example.net."}), dns.TypeA, StateReferral, 0},
		{"refused", msg(t, dns.RcodeRefused, false, nil, nil), dns.TypeA, StateError, 0},
		{"servfail", msg(t, dns.RcodeServerFailure, false, nil, nil), dns.TypeA, StateError, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := Classify(tc.m, "www.example.com.", tc.qtype)
			if r.State != tc.want || len(r.Records) != tc.n {
				t.Fatalf("state %d records %d, want %d %d", r.State, len(r.Records), tc.want, tc.n)
			}
			if tc.want == StateError && r.Err == nil {
				t.Fatal("error state without error")
			}
			if tc.want == StateCNAME && r.CNAME == nil {
				t.Fatal("CNAME not captured")
			}
		})
	}
	signed := msg(t, dns.RcodeSuccess, true, []string{
		"www.example.com. 60 IN A 192.0.2.1",
		"www.example.com. 60 IN RRSIG A 13 3 60 20300101000000 20200101000000 12345 example.com. AAAA",
	}, nil)
	if r := Classify(signed, "www.example.com.", dns.TypeA); !r.Signed {
		t.Fatal("RRSIG not detected")
	}
}

func TestQueryUDPAndTCPFallback(t *testing.T) {
	srv := dnstest.Start(t, "example.com.", zone, dnstest.Options{TruncateUDP: 3})
	c := &Client{Timeout: 2 * time.Second}
	s := Server{Host: "127.0.0.1", Addr: srv.Addr}
	ctx := context.Background()

	r := c.Query(ctx, s, "alias.example.com", dns.TypeCNAME, false)
	if r.State != StateData || r.TCP || len(r.Records) != 1 || !r.AA {
		t.Fatalf("CNAME over UDP: %+v", r)
	}
	r = c.Query(ctx, s, "big.example.com.", dns.TypeA, false)
	if r.State != StateData || !r.TCP || len(r.Records) != 5 {
		t.Fatalf("truncated answer not retried over TCP: %+v", r)
	}
	r = c.Query(ctx, s, "nothere.example.com.", dns.TypeA, false)
	if r.State != StateNXDomain {
		t.Fatalf("want NXDOMAIN: %+v", r)
	}
	r = c.Query(ctx, s, "www.example.org.", dns.TypeA, false)
	if r.State != StateError || !strings.Contains(r.Err.Error(), "REFUSED") {
		t.Fatalf("want REFUSED error: %+v", r)
	}
	if c.Queries() != 5 {
		t.Fatalf("Queries = %d, want 5 (one TCP retry)", c.Queries())
	}
}

func TestQueryTimeout(t *testing.T) {
	// A UDP socket that never answers and no TCP listener.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c := &Client{Timeout: 200 * time.Millisecond, Retries: 1}
	r := c.Query(context.Background(), Server{Addr: pc.LocalAddr().String()}, "example.com.", dns.TypeSOA, false)
	if r.State != StateError || r.Err == nil || !r.TCP {
		t.Fatalf("want error after TCP fallback: %+v", r)
	}
	if c.Queries() != 3 {
		t.Fatalf("Queries = %d, want 3 (2 UDP + 1 TCP)", c.Queries())
	}
}

func TestLookupDS(t *testing.T) {
	res := dnstest.Start(t, ".", `$ORIGIN .
$TTL 300
example.com. IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
`, dnstest.Options{Recursive: true})
	c := &Client{Timeout: 2 * time.Second}
	ds, err := c.LookupDS(context.Background(), res.Addr, "Example.COM")
	if err != nil || len(ds) != 1 || ds[0].KeyTag != 12345 {
		t.Fatalf("ds = %v err = %v", ds, err)
	}
	ds, err = c.LookupDS(context.Background(), res.Addr, "example.net")
	if err != nil || len(ds) != 0 {
		t.Fatalf("unsigned delegation: ds = %v err = %v", ds, err)
	}
	refusing := dnstest.Start(t, ".", "", dnstest.Options{Refuse: true})
	if _, err := c.LookupDS(context.Background(), refusing.Addr, "example.com"); err == nil {
		t.Fatal("expected error from refusing resolver")
	}
}

func TestRateLimit(t *testing.T) {
	l := &limiter{interval: 20 * time.Millisecond}
	start := time.Now()
	for i := 0; i < 6; i++ {
		if err := l.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 90*time.Millisecond {
		t.Fatalf("6 waits at 50/s took %v, want >= 100ms", el)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := &limiter{interval: time.Hour}
	_ = slow.wait(context.Background())
	if err := slow.wait(ctx); err == nil {
		t.Fatal("cancelled context must abort the wait")
	}
	unlimited := &limiter{}
	if err := unlimited.wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestClientRateLimiterPerServer(t *testing.T) {
	c := &Client{Rate: 10}
	first, again := c.limiter("192.0.2.1:53"), c.limiter("192.0.2.1:53")
	if first != again {
		t.Fatal("limiter not reused for the same server")
	}
	if c.limiter("192.0.2.1:53") == c.limiter("192.0.2.2:53") {
		t.Fatal("servers must have separate limiters")
	}
	if c.limiter("192.0.2.1:53").interval != 100*time.Millisecond {
		t.Fatalf("interval = %v", c.limiter("192.0.2.1:53").interval)
	}
}
