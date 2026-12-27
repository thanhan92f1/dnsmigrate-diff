package names

import (
	"reflect"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestExpand(t *testing.T) {
	tests := []struct{ in, want string }{
		{"@", "example.com."},
		{"", "example.com."},
		{"www", "www.example.com."},
		{"WWW", "www.example.com."},
		{"_dmarc", "_dmarc.example.com."},
		{"www.example.com", "www.example.com."},
		{"www.example.com.", "www.example.com."},
		{"example.com", "example.com."},
		{"host.example.net.", "host.example.net."},
		{"a.b", "a.b.example.com."},
	}
	for _, tc := range tests {
		if got := Expand("Example.COM", tc.in); got != tc.want {
			t.Errorf("Expand(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

const zoneText = `$ORIGIN example.com.
$TTL 3600
@       IN SOA ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 300
@       IN NS  ns1.example.com.
@       IN MX  10 mail.example.com.
@       IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==
www     IN CNAME web.example.net.
mail    IN A   192.0.2.25
_sip._tcp IN SRV 10 60 5060 sip.example.com.
ptr     IN PTR host.example.net.
outside.example.net. IN A 192.0.2.99
`

func TestFromZoneFile(t *testing.T) {
	s := Set{}
	n, err := s.FromZoneFile("example.com", strings.NewReader(zoneText), "test.zone")
	if err != nil {
		t.Fatal(err)
	}
	if n != 9 {
		t.Fatalf("records = %d, want 9", n)
	}
	if _, ok := s["outside.example.net."]; ok {
		t.Fatal("out-of-zone name was added")
	}
	apex := s["example.com."]
	if apex[dns.TypeSOA] || apex[dns.TypeNS] || apex[dns.TypeDNSKEY] {
		t.Fatalf("apex SOA/NS/DNSKEY must not be listed: %v", apex)
	}
	if !apex[dns.TypeMX] {
		t.Fatal("apex MX missing")
	}
	if !s["ptr.example.com."][dns.TypePTR] {
		t.Fatal("PTR type from zone file missing")
	}
}

func TestFromZoneFileError(t *testing.T) {
	s := Set{}
	if _, err := s.FromZoneFile("example.com", strings.NewReader("www IN A not-an-ip\n"), "bad.zone"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestTargets(t *testing.T) {
	s := Set{}
	if _, err := s.FromZoneFile("example.com", strings.NewReader(zoneText), "test.zone"); err != nil {
		t.Fatal(err)
	}
	s.AddLabels("example.com", []string{"api"})
	targets := s.Targets("example.com", nil)
	var order []string
	byName := map[string][]uint16{}
	for _, tg := range targets {
		order = append(order, tg.Name)
		byName[tg.Name] = tg.Types
	}
	wantOrder := []string{"example.com.", "_sip._tcp.example.com.", "api.example.com.", "mail.example.com.", "ptr.example.com.", "www.example.com."}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("order = %v, want %v", order, wantOrder)
	}
	has := func(name string, qt uint16) bool {
		for _, x := range byName[name] {
			if x == qt {
				return true
			}
		}
		return false
	}
	if !has("_sip._tcp.example.com.", dns.TypeSRV) || !has("_sip._tcp.example.com.", dns.TypeTLSA) {
		t.Fatal("underscore name lacks SRV/TLSA")
	}
	if has("www.example.com.", dns.TypeSRV) {
		t.Fatal("plain name should not get SRV")
	}
	if has("example.com.", dns.TypeNS) || has("example.com.", dns.TypeSOA) {
		t.Fatal("apex NS/SOA must be excluded")
	}
	if !has("ptr.example.com.", dns.TypePTR) || !has("ptr.example.com.", dns.TypeA) {
		t.Fatal("ptr name should have PTR plus defaults")
	}

	over := s.Targets("example.com", []uint16{dns.TypeA, dns.TypeNS})
	for _, tg := range over {
		if tg.Name == "api.example.com." && !reflect.DeepEqual(tg.Types, []uint16{dns.TypeA, dns.TypeNS}) {
			t.Fatalf("override types = %v", tg.Types)
		}
		if tg.Name == "example.com." && !reflect.DeepEqual(tg.Types, []uint16{dns.TypeA, dns.TypeMX}) {
			t.Fatalf("apex override types = %v", tg.Types)
		}
	}
}

func TestAddCommon(t *testing.T) {
	s := Set{}
	s.AddCommon("example.com", []string{"sel1", " "})
	for _, n := range []string{"example.com.", "www.example.com.", "_dmarc.example.com.", "sel1._domainkey.example.com."} {
		if _, ok := s[n]; !ok {
			t.Errorf("missing %s", n)
		}
	}
	if len(s) != len(CommonLabels)+1 {
		t.Fatalf("size = %d, want %d", len(s), len(CommonLabels)+1)
	}
}

func TestReadList(t *testing.T) {
	got, err := ReadList(strings.NewReader("www\n# comment\napi, cdn # trailing\n\n_dmarc\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"www", "api", "cdn", "_dmarc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseTypes(t *testing.T) {
	got, err := ParseTypes([]string{"a", " AAAA", "", "txt"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT}) {
		t.Fatalf("got %v", got)
	}
	if _, err := ParseTypes([]string{"NOPE"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestLess(t *testing.T) {
	z := "example.com."
	if !Less(z, z, "a.example.com.") || Less(z, "a.example.com.", z) {
		t.Fatal("apex must sort first")
	}
	if !Less(z, "a.example.com.", "a.a.example.com.") {
		t.Fatal("parent before child")
	}
	if Less(z, "a.example.com.", "a.example.com.") {
		t.Fatal("equal names are not less")
	}
}
