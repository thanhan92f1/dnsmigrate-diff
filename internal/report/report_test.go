package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/thanhan92f1/dnsmigrate-diff/internal/compare"
)

func sample() *compare.Report {
	rep := &compare.Report{
		Zone:         "example.com.",
		ParentDS:     "none (zone is not DNSSEC-delegated)",
		NamesChecked: 4,
		Queries:      48,
		Groups: []compare.GroupSummary{
			{Name: "old", DNSSEC: "unsigned", NS: []string{"ns1.old.example."},
				Servers: []compare.ServerSummary{{Host: "ns1.old.example", Address: "192.0.2.1:53", Serial: 10}}},
			{Name: "new", DNSSEC: "unsigned", NS: []string{"a.new.example."},
				Servers: []compare.ServerSummary{
					{Host: "a.new.example", Address: "198.51.100.1:53", Serial: 3},
					{Host: "198.51.100.2", Address: "198.51.100.2:53", Lame: true, Error: "rcode REFUSED"},
				}},
		},
		Findings: []compare.Finding{
			{Severity: compare.Critical, Kind: compare.KindLame, Group: "new", Server: "198.51.100.2:53", Message: "lame server"},
			{Severity: compare.Difference, Kind: compare.KindDifferent, Name: "api.example.com.", Type: "A", Group: "new",
				Message: "records differ", Baseline: []string{"A 192.0.2.30", "A 192.0.2.31"}, Values: []string{"A 192.0.2.31", "A 192.0.2.32"}},
			{Severity: compare.Warning, Kind: compare.KindSOASerial, Name: "example.com.", Type: "SOA", Group: "new",
				Message: "serials differ | drift", Details: []string{"a: 3", "b: 2"}},
		},
	}
	rep.Count(false)
	return rep
}

func TestDiffLines(t *testing.T) {
	got := diffLines([]string{"b", "a"}, []string{"b", "c"})
	want := []string{"- a", "  b", "+ c"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestText(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, sample(), "text"); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"Zone example.com.: DIFFERENT: 1 critical, 1 difference(s), 1 warning(s)",
		"Group old (baseline): DNSSEC unsigned",
		"ns1.old.example (192.0.2.1:53)  serial 10",
		"198.51.100.2:53  LAME: rcode REFUSED",
		"CRITICAL   lame",
		"- A 192.0.2.30",
		"  A 192.0.2.31",
		"+ A 192.0.2.32",
		"a: 3",
		"api.example.com. A [new]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
}

func TestTextEquivalent(t *testing.T) {
	rep := &compare.Report{Zone: "example.com.", Findings: []compare.Finding{{Severity: compare.Warning, Kind: "ttl", Message: "x"}}}
	rep.Count(false)
	var b bytes.Buffer
	if err := Text(&b, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "EQUIVALENT (with 1 warning(s))") || !strings.Contains(b.String(), "(zone)") {
		t.Fatalf("output:\n%s", b.String())
	}
}

func TestMarkdown(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, sample(), "markdown"); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# DNS migration diff: `example.com.`",
		"| old (baseline) | ns1.old.example 192.0.2.1:53 | 10 | ok |",
		"lame: rcode REFUSED",
		"| difference | different | api.example.com. | A | new | records differ<br>`- A 192.0.2.30`",
		`serials differ \| drift`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown lacks %q:\n%s", want, out)
		}
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, sample(), "json"); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	sum, _ := m["summary"].(map[string]any)
	if sum["equivalent"] != false || sum["critical"] != float64(1) {
		t.Fatalf("summary = %v", sum)
	}
	if len(m["findings"].([]any)) != 3 {
		t.Fatalf("findings = %v", m["findings"])
	}
}

func TestUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, sample(), "xml"); err == nil {
		t.Fatal("expected error")
	}
}
