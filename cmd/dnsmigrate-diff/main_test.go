package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/thanhan92f1/dnsmigrate-diff/internal/compare"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/dnstest"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/probe"
)

const oldZone = `$ORIGIN example.com.
$TTL 3600
@       IN SOA ns1.old.example. hostmaster.example.com. 10 7200 900 1209600 300
@       IN NS  ns1.old.example.
@       IN A   192.0.2.1
@       IN TXT "v=spf1 -all"
www     IN A   192.0.2.1
mail    IN A   192.0.2.25
`

const newZone = `$ORIGIN example.com.
$TTL 3600
@       IN SOA a.new.example. dns.new.example. 3 7200 900 1209600 300
@       IN NS  a.new.example.
@       IN A   192.0.2.1
@       IN TXT "v=spf1 " "-all"
www     IN A   192.0.2.1
mail    IN A   192.0.2.25
`

func runCLI(t *testing.T, o *options, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr, o)
	return code, stdout.String(), stderr.String()
}

func TestEquivalentExitZero(t *testing.T) {
	old := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	nw := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
	code, out, errOut := runCLI(t, nil, "--zone", "example.com", "--old", old.Addr, "--new", nw.Addr,
		"--skip-parent-ds", "--no-common", "--names", "www,mail")
	if code != exitEquivalent {
		t.Fatalf("exit %d, stdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "Zone example.com.: EQUIVALENT") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestDifferencesJSONExitOne(t *testing.T) {
	old := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	nw := dnstest.Start(t, "example.com.", strings.Replace(newZone, "mail    IN A   192.0.2.25\n", "", 1), dnstest.Options{})
	dir := t.TempDir()
	zoneFile := filepath.Join(dir, "example.com.zone")
	if err := os.WriteFile(zoneFile, []byte(oldZone), 0o600); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(dir, "report.json")
	code, _, errOut := runCLI(t, nil, "--zone", "example.com.", "--old", old.Addr, "--new", nw.Addr,
		"--skip-parent-ds", "--no-common", "--zone-file", zoneFile, "--format", "json", "--output", outFile,
		"--expect-ns", "a.new.example")
	if code != exitDifferent {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var rep compare.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, data)
	}
	if rep.Summary.Equivalent || rep.Summary.Difference != 1 {
		t.Fatalf("summary = %+v\n%s", rep.Summary, data)
	}
	if rep.Findings[0].Kind != compare.KindMissing || rep.Findings[0].Name != "mail.example.com." {
		t.Fatalf("finding = %+v", rep.Findings[0])
	}
	if rep.Queries == 0 || rep.NamesChecked != 3 {
		t.Fatalf("queries %d names %d", rep.Queries, rep.NamesChecked)
	}
}

func TestMarkdownAndStrict(t *testing.T) {
	old := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	nw := dnstest.Start(t, "example.com.", strings.Replace(newZone, "www     IN A", "www 60  IN A", 1), dnstest.Options{})
	args := []string{"--zone", "example.com", "--group", "current=" + old.Addr, "--group", "next=" + nw.Addr,
		"--skip-parent-ds", "--no-common", "--names", "www", "--format", "markdown"}
	code, out, errOut := runCLI(t, nil, args...)
	if code != exitEquivalent {
		t.Fatalf("TTL-only difference must exit 0, got %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(out, "| warning | ttl | www.example.com. | A | next |") || !strings.Contains(out, "current (baseline)") {
		t.Fatalf("markdown output:\n%s", out)
	}
	code, _, _ = runCLI(t, nil, append(args, "--strict")...)
	if code != exitDifferent {
		t.Fatalf("--strict exit %d, want 1", code)
	}
	code, out, _ = runCLI(t, nil, append(args, "--ignore-ttl", "--strict")...)
	if code != exitEquivalent || !strings.Contains(out, "No differences found.") {
		t.Fatalf("--ignore-ttl exit %d\n%s", code, out)
	}
}

func TestHostNamesAndParentDS(t *testing.T) {
	old := dnstest.Start(t, "example.com.", oldZone, dnstest.Options{})
	nw := dnstest.Start(t, "example.com.", newZone, dnstest.Options{})
	_, oldPort, _ := net.SplitHostPort(old.Addr)
	_, newPort, _ := net.SplitHostPort(nw.Addr)
	o := &options{
		lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
		parentDSCheck: func(_ context.Context, _ *probe.Client, resolver, zone string) ([]*dns.DS, error) {
			if resolver != "192.0.2.53:53" || zone != "example.com." {
				return nil, errors.New("unexpected resolver " + resolver + " zone " + zone)
			}
			return []*dns.DS{{Hdr: dns.RR_Header{Name: zone}, KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: "00"}}, nil
		},
	}
	code, out, errOut := runCLI(t, o, "--zone", "example.com", "--old", "ns1.old.example:"+oldPort,
		"--new", "a.new.example:"+newPort, "--resolver", "192.0.2.53", "--no-common")
	if code != exitDifferent {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	// Both groups are unsigned while the parent has a DS: critical for "new".
	if !strings.Contains(out, "CRITICAL") || !strings.Contains(out, "a.new.example (127.0.0.1:"+newPort+")") {
		t.Fatalf("output:\n%s", out)
	}
	if strings.Contains(out, "ns-mismatch") {
		t.Fatalf("apex NS matches the host names, no mismatch expected:\n%s", out)
	}
}

func TestDefaultResolver(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(p, []byte("nameserver 192.0.2.53\nnameserver 192.0.2.54\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := defaultResolver(p); got != "192.0.2.53:53" {
		t.Fatalf("defaultResolver = %q", got)
	}
	if got := defaultResolver(filepath.Join(dir, "missing")); got != "" {
		t.Fatalf("missing file gave %q", got)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no zone", []string{"--old", "192.0.2.1", "--new", "192.0.2.2"}, "--zone is required"},
		{"one group", []string{"--zone", "example.com", "--old", "192.0.2.1"}, "at least two"},
		{"bad format", []string{"--zone", "example.com", "--old", "192.0.2.1", "--new", "192.0.2.2", "--format", "xml"}, "unknown format"},
		{"bad family", []string{"--zone", "example.com", "--old", "192.0.2.1", "--new", "192.0.2.2", "--ip-family", "5"}, "--ip-family"},
		{"bad type", []string{"--zone", "example.com", "--old", "192.0.2.1", "--new", "192.0.2.2", "--types", "A,BOGUS"}, "unknown record type"},
		{"bad group", []string{"--zone", "example.com", "--group", "noequals"}, "NAME=ns1,ns2"},
		{"duplicate group", []string{"--zone", "example.com", "--old", "192.0.2.1", "--group", "old=192.0.2.2"}, "used twice"},
		{"empty group", []string{"--zone", "example.com", "--old", "192.0.2.1", "--group", "x="}, "no servers"},
		{"extra arg", []string{"--zone", "example.com", "stray"}, "unexpected argument"},
		{"bad server", []string{"--zone", "example.com", "--old", "a:b:c", "--new", "192.0.2.2"}, "cannot parse"},
		{"missing zone file", []string{"--zone", "example.com", "--old", "192.0.2.1", "--new", "192.0.2.2", "--zone-file", "/nonexistent/zone"}, "zone"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := runCLI(t, nil, tc.args...)
			if code != exitError {
				t.Fatalf("exit %d, want 2 (stderr %q)", code, errOut)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr %q does not contain %q", errOut, tc.want)
			}
		})
	}
}

func TestVersionAndHelp(t *testing.T) {
	code, out, _ := runCLI(t, nil, "--version")
	if code != 0 || !strings.HasPrefix(out, "dnsmigrate-diff ") {
		t.Fatalf("version: %d %q", code, out)
	}
	code, _, errOut := runCLI(t, nil, "-h")
	if code != 0 || !strings.Contains(errOut, "Usage: dnsmigrate-diff") {
		t.Fatalf("help: %d %q", code, errOut)
	}
}

func TestSplitListAndExpectedNS(t *testing.T) {
	if got := strings.Join(splitList(" a, b ,,c d"), "|"); got != "a|b|c|d" {
		t.Fatalf("splitList = %q", got)
	}
	got := expectedNS([]string{"NS1.example.net", "192.0.2.1", "ns2.example.net:5353", "[2001:db8::1]:53"})
	if strings.Join(got, " ") != "ns1.example.net. ns2.example.net." {
		t.Fatalf("expectedNS = %v", got)
	}
}
