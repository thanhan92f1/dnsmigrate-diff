package compare

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/thanhan92f1/dnsmigrate-diff/internal/dnstest"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/names"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/probe"
)

const oldZone = `$ORIGIN example.com.
$TTL 3600
@       IN SOA ns1.old.example. hostmaster.example.com. 2026010101 7200 900 1209600 300
@       IN NS  ns1.old.example.
@       IN NS  ns2.old.example.
@       IN A   192.0.2.1
@       IN MX  10 mail.example.com.
@       IN TXT "v=spf1 " "ip4:192.0.2.0/24 -all"
www     IN CNAME example.com.
mail    IN A   192.0.2.25
api     IN A   192.0.2.30
api     IN A   192.0.2.31
_dmarc  IN TXT "v=DMARC1; p=none"
legacy  IN A   192.0.2.99
shop    IN A   192.0.2.40
`

// newZone serves the same data with a different provider's NS/SOA and a
// different TXT string split: semantically equivalent to oldZone.
const newZone = `$ORIGIN example.com.
$TTL 3600
@       IN SOA a.new.example. dns.new.example. 7 7200 900 1209600 300
@       IN NS  a.new.example.
@       IN NS  b.new.example.
@       IN A   192.0.2.1
@       IN MX  10 MAIL.example.com.
@       IN TXT "v=spf1 ip4:192.0.2.0/24 -all"
www     IN CNAME EXAMPLE.com.
mail    IN A   192.0.2.25
api     IN A   192.0.2.31
api     IN A   192.0.2.30
_dmarc  IN TXT "v=DMARC1; " "p=none"
legacy  IN A   192.0.2.99
shop    IN A   192.0.2.40
`

func targets(t *testing.T, zone string, extra ...string) []names.Target {
	t.Helper()
	s := names.Set{}
	s.Add(zone, zone, 0)
	s.AddLabels(zone, append([]string{"www", "mail", "api", "_dmarc", "legacy", "shop", "beta", "nothere"}, extra...))
	return s.Targets(zone, nil)
}

func group(name string, expect []string, srvs ...*dnstest.Server) Group {
	g := Group{Name: name, ExpectNS: expect}
	for _, s := range srvs {
		g.Servers = append(g.Servers, probe.Server{Host: "127.0.0.1", Addr: s.Addr})
	}
	return g
}

func runCompare(t *testing.T, cfg Config) *Report {
	t.Helper()
	if cfg.Zone == "" {
		cfg.Zone = "example.com."
	}
	if cfg.Targets == nil {
		cfg.Targets = targets(t, cfg.Zone)
	}
	if cfg.Client == nil {
		cfg.Client = &probe.Client{Timeout: 2 * time.Second}
	}
	if !cfg.ParentDS.Known && cfg.ParentDS.Err == nil {
		cfg.ParentDS = ParentDS{Known: true}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func find(rep *Report, kind, name string) []Finding {
	var out []Finding
	for _, f := range rep.Findings {
		if f.Kind == kind && (name == "" || f.Name == name) {
			out = append(out, f)
		}
	}
	return out
}

func dump(rep *Report) string {
	var b strings.Builder
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "%s %s %s %s [%s] %s %s base=%v vals=%v\n", f.Severity, f.Kind, f.Name, f.Type, f.Group, f.Server, f.Message, f.Baseline, f.Values)
	}
	return b.String()
}

func TestEquivalentZones(t *testing.T) {
	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	old2 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
	new2 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
	rep := runCompare(t, Config{Groups: []Group{
		group("old", []string{"ns1.old.example", "ns2.old.example"}, old1, old2),
		group("new", []string{"a.new.example.", "B.new.example"}, new1, new2),
	}})
	if !rep.Summary.Equivalent || len(rep.Findings) != 0 {
		t.Fatalf("expected equivalent, got:\n%s", dump(rep))
	}
	if rep.Groups[0].Servers[0].Serial != 2026010101 || rep.Groups[1].Servers[1].Serial != 7 {
		t.Fatalf("serials not reported: %+v", rep.Groups)
	}
	if got := strings.Join(rep.Groups[1].NS, " "); got != "a.new.example. b.new.example." {
		t.Fatalf("apex NS = %q", got)
	}
	if rep.Groups[0].DNSSEC != "unsigned" {
		t.Fatalf("DNSSEC = %q", rep.Groups[0].DNSSEC)
	}
	if rep.NamesChecked != 9 {
		t.Fatalf("NamesChecked = %d", rep.NamesChecked)
	}
}

func TestDifferences(t *testing.T) {
	changed := strings.NewReplacer(
		"api     IN A   192.0.2.30\n", "api     IN A   192.0.2.32\n",
		"legacy  IN A   192.0.2.99\n", "",
		"shop    IN A   192.0.2.40\n", "shop    IN CNAME shops.example.net.\nbeta    IN A 198.51.100.1\n",
		"mail    IN A   192.0.2.25\n", "mail 300 IN A   192.0.2.25\n",
	).Replace(newZone)
	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", changed, dnstest.Options{})
	rep := runCompare(t, Config{Groups: []Group{
		group("old", nil, old1),
		group("new", []string{"a.new.example.", "c.new.example."}, new1),
	}})
	if rep.Summary.Equivalent {
		t.Fatalf("expected differences:\n%s", dump(rep))
	}

	if f := find(rep, KindDifferent, "api.example.com."); len(f) != 1 || f[0].Type != "A" ||
		strings.Join(f[0].Baseline, ",") != "A 192.0.2.30,A 192.0.2.31" || strings.Join(f[0].Values, ",") != "A 192.0.2.31,A 192.0.2.32" {
		t.Fatalf("api diff wrong:\n%s", dump(rep))
	}
	if f := find(rep, KindMissing, "legacy.example.com."); len(f) != 1 || f[0].Type != "A" {
		t.Fatalf("legacy missing not found:\n%s", dump(rep))
	}
	if f := find(rep, KindExtra, "beta.example.com."); len(f) != 1 {
		t.Fatalf("beta extra not found:\n%s", dump(rep))
	}
	conf := find(rep, KindCNAMEConflict, "shop.example.com.")
	if len(conf) == 0 || conf[0].Type != "A" {
		t.Fatalf("shop cname conflict not found:\n%s", dump(rep))
	}
	// The CNAME type query itself sees "nothing" at the baseline, a CNAME at new.
	if f := find(rep, KindExtra, "shop.example.com."); len(f) != 1 || f[0].Type != "CNAME" {
		t.Fatalf("shop CNAME extra not found:\n%s", dump(rep))
	}
	if f := find(rep, KindTTL, "mail.example.com."); len(f) != 1 || f[0].Severity != Warning {
		t.Fatalf("mail TTL warning not found:\n%s", dump(rep))
	}
	ns := find(rep, KindNSMismatch, "example.com.")
	if len(ns) != 1 || !strings.Contains(ns[0].Message, "missing: c.new.example.") ||
		!strings.Contains(ns[0].Message, "unexpected: b.new.example.") {
		t.Fatalf("NS mismatch not found:\n%s", dump(rep))
	}
	if len(find(rep, KindDifferent, "www.example.com.")) != 0 || len(find(rep, KindDifferent, "_dmarc.example.com.")) != 0 {
		t.Fatalf("unexpected differences for equivalent names:\n%s", dump(rep))
	}
	// Critical/difference findings sort before warnings.
	last := 0
	for _, f := range rep.Findings {
		if f.Severity.Rank() < last {
			t.Fatalf("findings not sorted by severity:\n%s", dump(rep))
		}
		last = f.Severity.Rank()
	}
}

func TestIgnoreTTL(t *testing.T) {
	changed := strings.Replace(newZone, "mail    IN A", "mail 60 IN A", 1)
	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", changed, dnstest.Options{})
	groups := []Group{group("old", nil, old1), group("new", nil, new1)}
	rep := runCompare(t, Config{Groups: groups})
	if len(find(rep, KindTTL, "")) != 1 || !rep.Summary.Equivalent {
		t.Fatalf("want exactly one TTL warning and equivalence:\n%s", dump(rep))
	}
	rep.Count(true)
	if rep.Summary.Equivalent {
		t.Fatal("strict mode must treat warnings as differences")
	}
	rep = runCompare(t, Config{Groups: groups, IgnoreTTL: true})
	if len(rep.Findings) != 0 {
		t.Fatalf("IgnoreTTL still reports:\n%s", dump(rep))
	}
}

func TestGroupInconsistency(t *testing.T) {
	lagging := strings.NewReplacer(
		"7 7200", "6 7200",
		"api     IN A   192.0.2.30\n", "",
	).Replace(newZone)
	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
	new2 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
	new3 := dnstest.Start(t, "example.com.", lagging, dnstest.Options{})
	rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1, new2, new3)}})
	inc := find(rep, KindGroupInconsistent, "api.example.com.")
	if len(inc) != 1 || len(inc[0].Details) != 3 {
		t.Fatalf("group inconsistency not found:\n%s", dump(rep))
	}
	// The majority answer is used for the cross-group comparison.
	if len(find(rep, KindDifferent, "api.example.com.")) != 0 {
		t.Fatalf("majority answer not used:\n%s", dump(rep))
	}
	if f := find(rep, KindSOASerial, "example.com."); len(f) != 1 || f[0].Severity != Warning {
		t.Fatalf("serial drift not found:\n%s", dump(rep))
	}
}

func TestLameServers(t *testing.T) {
	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
	refused := dnstest.Start(t, "example.com.", newZone, dnstest.Options{Refuse: true})
	noAA := dnstest.Start(t, "example.com.", newZone, dnstest.Options{NoAA: true})
	rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1, refused, noAA)}})
	lame := find(rep, KindLame, "")
	if len(lame) != 2 {
		t.Fatalf("want 2 lame findings:\n%s", dump(rep))
	}
	for _, f := range lame {
		if f.Severity != Critical {
			t.Fatalf("lame server in new group must be critical: %+v", f)
		}
	}
	if !strings.Contains(dump(rep), "REFUSED") || !strings.Contains(dump(rep), "AA bit clear") {
		t.Fatalf("lame reasons missing:\n%s", dump(rep))
	}
	if len(find(rep, KindDifferent, "")) != 0 || len(find(rep, KindMissing, "")) != 0 {
		t.Fatalf("lame servers must be excluded from the comparison:\n%s", dump(rep))
	}
}

func TestNoUsableServers(t *testing.T) {
	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	refused := dnstest.Start(t, "example.com.", newZone, dnstest.Options{Refuse: true})
	rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, refused)}})
	if len(find(rep, KindNoServers, "")) != 1 || rep.Summary.Critical < 2 {
		t.Fatalf("want no-usable-servers critical:\n%s", dump(rep))
	}

	ctx := context.Background()
	_, err := Run(ctx, Config{Zone: "example.com.", Client: &probe.Client{Timeout: time.Second},
		Groups: []Group{group("old", nil, refused), group("new", nil, old1)}})
	if !errors.Is(err, ErrBaselineUnusable) {
		t.Fatalf("err = %v, want ErrBaselineUnusable", err)
	}
	if _, err := Run(ctx, Config{Groups: []Group{group("old", nil, old1)}}); err == nil {
		t.Fatal("single group must be rejected")
	}
	if _, err := Run(ctx, Config{Groups: []Group{group("old", nil, old1), {Name: "empty"}}}); err == nil {
		t.Fatal("empty group must be rejected")
	}
}

func TestCNAMECoexistence(t *testing.T) {
	broken := newZone + "both    IN CNAME example.net.\nboth    IN TXT \"oops\"\n"
	base := oldZone + "both    IN CNAME example.net.\n"
	old1 := dnstest.Start(t, "example.com.", base, dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", broken, dnstest.Options{})
	rep := runCompare(t, Config{
		Groups:  []Group{group("old", nil, old1), group("new", nil, new1)},
		Targets: targets(t, "example.com.", "both"),
	})
	var coexist []Finding
	for _, f := range find(rep, KindCNAMEConflict, "both.example.com.") {
		if f.Server != "" {
			coexist = append(coexist, f)
		}
	}
	if len(coexist) != 1 || coexist[0].Group != "new" || !strings.Contains(coexist[0].Message, "TXT") {
		t.Fatalf("CNAME coexistence not reported:\n%s", dump(rep))
	}
}

func TestNXDomainVersusNoData(t *testing.T) {
	// "deep.sub" makes "sub" an empty non-terminal (NODATA) at the new provider.
	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", newZone+"deep.sub IN TXT \"x\"\n", dnstest.Options{})
	rep := runCompare(t, Config{
		Groups:  []Group{group("old", nil, old1), group("new", nil, new1)},
		Targets: targets(t, "example.com.", "sub"),
	})
	f := find(rep, KindExistence, "sub.example.com.")
	if len(f) == 0 || f[0].Severity != Warning {
		t.Fatalf("NXDOMAIN vs NODATA not reported:\n%s", dump(rep))
	}
}

func TestDelegationReferral(t *testing.T) {
	old1 := dnstest.Start(t, "example.com.", oldZone+"child IN NS ns.child.example.net.\n", dnstest.Options{})
	new1 := dnstest.Start(t, "example.com.", newZone+"child IN NS ns.other.example.net.\n", dnstest.Options{})
	rep := runCompare(t, Config{
		Groups:  []Group{group("old", nil, old1), group("new", nil, new1)},
		Targets: targets(t, "example.com.", "child", "www.child"),
	})
	f := find(rep, KindDifferent, "child.example.com.")
	if len(f) == 0 || !strings.Contains(strings.Join(f[0].Baseline, " "), "delegated: NS ns.child.example.net.") {
		t.Fatalf("delegation difference not reported:\n%s", dump(rep))
	}
}

func newKey(t *testing.T) *dns.DNSKEY {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	if _, err := k.Generate(256); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestDNSSEC(t *testing.T) {
	oldKey := newKey(t)
	otherKey := newKey(t)
	ds := oldKey.ToDS(dns.SHA256)
	parent := ParentDS{Known: true, Records: []*dns.DS{ds}}

	old1 := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	old1.Add(oldKey)

	t.Run("unsigned at new with DS at parent is critical", func(t *testing.T) {
		new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
		rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1)}, ParentDS: parent})
		f := find(rep, KindDNSSEC, "")
		if len(f) != 1 || f[0].Severity != Critical || !strings.Contains(f[0].Message, "unsigned") {
			t.Fatalf("want critical unsigned finding:\n%s", dump(rep))
		}
		if !strings.Contains(rep.Groups[0].DNSSEC, "KSK, matches parent DS") {
			t.Fatalf("baseline DNSSEC description = %q", rep.Groups[0].DNSSEC)
		}
		if !strings.HasPrefix(rep.ParentDS, "present: ") {
			t.Fatalf("ParentDS = %q", rep.ParentDS)
		}
	})

	t.Run("signed with a key the DS does not match is critical", func(t *testing.T) {
		new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
		new1.Add(otherKey)
		rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1)}, ParentDS: parent})
		f := find(rep, KindDNSSEC, "")
		if len(f) != 1 || f[0].Severity != Critical || !strings.Contains(f[0].Message, "matches a DS") {
			t.Fatalf("want critical DS mismatch:\n%s", dump(rep))
		}
	})

	t.Run("multi-signer with the old KSK imported is fine", func(t *testing.T) {
		new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
		new1.Add(oldKey, otherKey)
		rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1)}, ParentDS: parent})
		if len(find(rep, KindDNSSEC, "")) != 0 || !rep.Summary.Equivalent {
			t.Fatalf("unexpected DNSSEC findings:\n%s", dump(rep))
		}
	})

	t.Run("signed at old, unsigned at new, no DS is a warning", func(t *testing.T) {
		new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
		rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1)}, ParentDS: ParentDS{Known: true}})
		f := find(rep, KindDNSSEC, "")
		if len(f) != 1 || f[0].Severity != Warning || !strings.Contains(f[0].Message, "protection is lost") {
			t.Fatalf("want warning:\n%s", dump(rep))
		}
	})

	t.Run("unknown parent DS is a warning", func(t *testing.T) {
		new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
		rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1)},
			ParentDS: ParentDS{Err: errors.New("resolver unreachable")}})
		if len(find(rep, KindDNSSEC, "")) != 2 || !rep.Summary.Equivalent {
			t.Fatalf("want two DNSSEC warnings:\n%s", dump(rep))
		}
		if !strings.Contains(rep.ParentDS, "resolver unreachable") {
			t.Fatalf("ParentDS = %q", rep.ParentDS)
		}
	})

	t.Run("partially signed group", func(t *testing.T) {
		new1 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
		new1.Add(oldKey)
		new2 := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
		rep := runCompare(t, Config{Groups: []Group{group("old", nil, old1), group("new", nil, new1, new2)}, ParentDS: parent})
		f := find(rep, KindDNSSEC, "")
		if len(f) == 0 || f[0].Severity != Critical || !strings.Contains(f[0].Message, "only 1 of 2") {
			t.Fatalf("want partial signing critical:\n%s", dump(rep))
		}
	})
}

func TestMatchDS(t *testing.T) {
	k := newKey(t)
	other := newKey(t)
	ds256 := k.ToDS(dns.SHA256)
	if ok, checkable := matchDS([]*dns.DNSKEY{other, k}, []*dns.DS{ds256}); !ok || !checkable {
		t.Fatal("expected match")
	}
	if ok, checkable := matchDS([]*dns.DNSKEY{other}, []*dns.DS{ds256}); ok || !checkable {
		t.Fatal("expected checkable mismatch")
	}
	odd := &dns.DS{KeyTag: 1, Algorithm: 13, DigestType: 99, Digest: "00"}
	if ok, checkable := matchDS([]*dns.DNSKEY{k}, []*dns.DS{odd}); ok || checkable {
		t.Fatal("unknown digest type must be uncheckable")
	}
}

func TestCount(t *testing.T) {
	r := &Report{Findings: []Finding{{Severity: Warning}, {Severity: Info}}}
	r.Count(false)
	if !r.Summary.Equivalent || r.Summary.Warning != 1 || r.Summary.Info != 1 {
		t.Fatalf("summary = %+v", r.Summary)
	}
	r.Findings = append(r.Findings, Finding{Severity: Critical})
	r.Count(false)
	if r.Summary.Equivalent || r.Summary.Critical != 1 {
		t.Fatalf("summary = %+v", r.Summary)
	}
}
