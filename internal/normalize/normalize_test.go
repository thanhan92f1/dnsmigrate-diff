package normalize

import (
	"reflect"
	"testing"

	"github.com/miekg/dns"
)

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return rr
}

func rrs(t *testing.T, lines ...string) []dns.RR {
	t.Helper()
	out := make([]dns.RR, 0, len(lines))
	for _, l := range lines {
		out = append(out, mustRR(t, l))
	}
	return out
}

func TestRData(t *testing.T) {
	tests := []struct {
		name string
		rr   string
		want string
	}{
		{"A", "www.example.com. 300 IN A 192.0.2.10", "192.0.2.10"},
		{"AAAA long form", "www.example.com. 300 IN AAAA 2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"CNAME case", "www.example.com. 300 IN CNAME Edge.Example.NET.", "edge.example.net."},
		{"MX case", "example.com. 300 IN MX 10 MAIL.example.com.", "10 mail.example.com."},
		{"TXT split strings", `example.com. 300 IN TXT "v=spf1 " "-all"`, `"v=spf1 -all"`},
		{"TXT single string", `example.com. 300 IN TXT "v=spf1 -all"`, `"v=spf1 -all"`},
		{"SRV", "_sip._tcp.example.com. 300 IN SRV 10 60 5060 SIP.example.com.", "10 60 5060 sip.example.com."},
		{"CAA tag case", `example.com. 300 IN CAA 0 ISSUE "ca.example.net"`, `0 issue "ca.example.net"`},
		{"TLSA hex case", "_443._tcp.www.example.com. 300 IN TLSA 3 1 1 ABCDEF0123", "3 1 1 abcdef0123"},
		{"NS", "example.com. 300 IN NS NS1.Example.NET.", "ns1.example.net."},
		{"DS", "example.com. 300 IN DS 12345 13 2 ABCDEF", "12345 13 2 abcdef"},
		{"PTR", "10.2.0.192.in-addr.arpa. 300 IN PTR Host.Example.com.", "host.example.com."},
		{"SOA", "example.com. 300 IN SOA NS1.example.com. Hostmaster.example.com. 7 3600 900 604800 300",
			"ns1.example.com. hostmaster.example.com. 7 3600 900 604800 300"},
		{"fallback HINFO", `example.com. 300 IN HINFO "cpu" "os"`, `"cpu" "os"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := RData(mustRR(t, tc.rr)); got != tc.want {
				t.Fatalf("RData = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSetEqual(t *testing.T) {
	tests := []struct {
		name string
		a, b []string
		want bool
	}{
		{
			name: "order and TTL insensitive",
			a:    []string{"example.com. 300 IN A 192.0.2.1", "example.com. 300 IN A 192.0.2.2"},
			b:    []string{"EXAMPLE.com. 60 IN A 192.0.2.2", "example.com. 60 IN A 192.0.2.1"},
			want: true,
		},
		{
			name: "TXT concatenation",
			a:    []string{`example.com. 300 IN TXT "hello " "world"`},
			b:    []string{`example.com. 300 IN TXT "hello world"`},
			want: true,
		},
		{
			name: "TXT multiple records are not concatenated together",
			a:    []string{`example.com. 300 IN TXT "hello" `, `example.com. 300 IN TXT "world"`},
			b:    []string{`example.com. 300 IN TXT "helloworld"`},
			want: false,
		},
		{
			name: "different address",
			a:    []string{"example.com. 300 IN A 192.0.2.1"},
			b:    []string{"example.com. 300 IN A 192.0.2.3"},
			want: false,
		},
		{
			name: "duplicates collapse",
			a:    []string{"example.com. 300 IN A 192.0.2.1", "example.com. 300 IN A 192.0.2.1"},
			b:    []string{"example.com. 300 IN A 192.0.2.1"},
			want: true,
		},
		{
			name: "MX preference matters",
			a:    []string{"example.com. 300 IN MX 10 mx.example.com."},
			b:    []string{"example.com. 300 IN MX 20 mx.example.com."},
			want: false,
		},
		{
			name: "empty sets",
			want: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := NewSet(rrs(t, tc.a...))
			b := NewSet(rrs(t, tc.b...))
			if got := a.Equal(b); got != tc.want {
				t.Fatalf("Equal = %v, want %v (a=%v b=%v)", got, tc.want, a, b)
			}
			if got := a.Key() == b.Key(); got != tc.want {
				t.Fatalf("Key equality = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSetDiff(t *testing.T) {
	a := NewSet(rrs(t, "example.com. 300 IN A 192.0.2.1", "example.com. 300 IN A 192.0.2.2"))
	b := NewSet(rrs(t, "example.com. 300 IN A 192.0.2.2", "example.com. 300 IN A 192.0.2.3"))
	removed, added := a.Diff(b)
	if !reflect.DeepEqual(removed, []string{"192.0.2.1"}) {
		t.Fatalf("removed = %v", removed)
	}
	if !reflect.DeepEqual(added, []string{"192.0.2.3"}) {
		t.Fatalf("added = %v", added)
	}
	removed, added = a.Diff(a)
	if removed != nil || added != nil {
		t.Fatalf("self diff not empty: %v %v", removed, added)
	}
}

func TestMinTTL(t *testing.T) {
	if got := MinTTL(nil); got != 0 {
		t.Fatalf("MinTTL(nil) = %d", got)
	}
	got := MinTTL(rrs(t, "example.com. 300 IN A 192.0.2.1", "example.com. 60 IN A 192.0.2.2", "example.com. 120 IN A 192.0.2.3"))
	if got != 60 {
		t.Fatalf("MinTTL = %d, want 60", got)
	}
}

func TestName(t *testing.T) {
	if got := Name("WWW.Example.COM"); got != "www.example.com." {
		t.Fatalf("Name = %q", got)
	}
}
