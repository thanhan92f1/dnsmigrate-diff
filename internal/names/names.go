// Package names builds the list of owner names (and record types) to compare,
// from a zone file, an AXFR, a user-supplied names list and a built-in list of
// labels that most zones use.
package names

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DefaultSelectors are DKIM selectors that are tried when the user does not
// pass their own list. They are common defaults of mail providers and MTAs.
var DefaultSelectors = []string{"default", "dkim", "google", "k1", "mail", "s1", "s2", "selector1", "selector2"}

// CommonLabels are labels relative to the zone apex that are worth checking in
// almost every zone. "@" is the apex.
var CommonLabels = []string{
	"@", "www", "mail", "smtp", "imap", "pop", "webmail", "ftp", "api", "cdn",
	"autodiscover", "autoconfig", "mta-sts", "_mta-sts", "_dmarc", "_smtp._tls",
	"_autodiscover._tcp", "_submission._tcp", "_submissions._tcp", "_imaps._tcp", "_pop3s._tcp",
	"_sip._tls", "_sipfederationtls._tcp", "_caldavs._tcp", "_carddavs._tcp",
	"_xmpp-client._tcp", "_xmpp-server._tcp",
}

// skipTypes are record types that are never diffed record-by-record because
// they legitimately differ between providers or are handled separately.
var skipTypes = map[uint16]bool{
	dns.TypeRRSIG:      true,
	dns.TypeNSEC:       true,
	dns.TypeNSEC3:      true,
	dns.TypeNSEC3PARAM: true,
	dns.TypeDNSKEY:     true,
	dns.TypeCDS:        true,
	dns.TypeCDNSKEY:    true,
}

// Set maps canonical owner names to the record types seen for them.
// A name with an empty type set is still checked with the default types.
type Set map[string]map[uint16]bool

// Add records name (and optionally qtype) in the set. Names outside zone are ignored
// and false is returned.
func (s Set) Add(zone, name string, qtype uint16) bool {
	zone = dns.CanonicalName(zone)
	name = dns.CanonicalName(name)
	if !dns.IsSubDomain(zone, name) {
		return false
	}
	types, ok := s[name]
	if !ok {
		types = make(map[uint16]bool)
		s[name] = types
	}
	apexOnly := name == zone && (qtype == dns.TypeSOA || qtype == dns.TypeNS)
	if qtype != 0 && !skipTypes[qtype] && !apexOnly {
		types[qtype] = true
	}
	return true
}

// Expand turns a label or name given by the user into an absolute owner name.
// "@" is the apex, a name ending in a dot is absolute, anything else is
// relative to zone. An absolute name that already ends in the zone name is
// kept as is.
func Expand(zone, label string) string {
	zone = dns.CanonicalName(zone)
	label = strings.TrimSpace(label)
	switch {
	case label == "" || label == "@":
		return zone
	case strings.HasSuffix(label, "."):
		return dns.CanonicalName(label)
	}
	candidate := dns.CanonicalName(label)
	if candidate == zone || dns.IsSubDomain(zone, candidate) {
		return candidate
	}
	return dns.CanonicalName(label + "." + zone)
}

// AddLabels adds user-supplied labels or names.
func (s Set) AddLabels(zone string, labels []string) {
	for _, l := range labels {
		if strings.TrimSpace(l) == "" {
			continue
		}
		s.Add(zone, Expand(zone, l), 0)
	}
}

// AddCommon adds the built-in labels plus "<selector>._domainkey" for every selector.
func (s Set) AddCommon(zone string, selectors []string) {
	s.AddLabels(zone, CommonLabels)
	for _, sel := range selectors {
		sel = strings.TrimSpace(sel)
		if sel == "" {
			continue
		}
		s.Add(zone, Expand(zone, sel+"._domainkey"), dns.TypeTXT)
	}
}

// ReadList reads names from r: one per line, '#' starts a comment.
func ReadList(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for _, f := range strings.Fields(line) {
			out = append(out, strings.TrimSuffix(f, ","))
		}
	}
	return out, sc.Err()
}

// FromZoneFile parses a zone in RFC 1035 master file format and adds every owner
// name and record type it contains. It returns the number of records read.
func (s Set) FromZoneFile(zone string, r io.Reader, filename string) (int, error) {
	zp := dns.NewZoneParser(r, dns.CanonicalName(zone), filename)
	n := 0
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		n++
		s.Add(zone, rr.Header().Name, rr.Header().Rrtype)
	}
	if err := zp.Err(); err != nil {
		return n, fmt.Errorf("zone file %s: %w", filename, err)
	}
	return n, nil
}

// FromAXFR transfers the zone from server (host:port) and adds every owner
// name and type it contains. It returns the number of records received.
func (s Set) FromAXFR(zone, server string, timeout time.Duration) (int, error) {
	t := &dns.Transfer{DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout}
	m := new(dns.Msg)
	m.SetAxfr(dns.CanonicalName(zone))
	ch, err := t.In(m, server)
	if err != nil {
		return 0, fmt.Errorf("AXFR from %s: %w", server, err)
	}
	n := 0
	var firstErr error
	for env := range ch {
		if env.Error != nil {
			if firstErr == nil {
				firstErr = env.Error
			}
			continue
		}
		for _, rr := range env.RR {
			n++
			s.Add(zone, rr.Header().Name, rr.Header().Rrtype)
		}
	}
	if firstErr != nil {
		return n, fmt.Errorf("AXFR from %s: %w", server, firstErr)
	}
	if n == 0 {
		return 0, errors.New("AXFR from " + server + ": no records received")
	}
	return n, nil
}

// Target is one owner name and the record types to query for it.
type Target struct {
	Name  string
	Types []uint16
}

// DefaultTypes are queried for every name unless the user overrides the list.
var DefaultTypes = []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeTXT, dns.TypeCAA}

// underscoreTypes are added for names whose first label starts with '_'
// (service and protocol labels).
var underscoreTypes = []uint16{dns.TypeSRV, dns.TypeTLSA}

// Targets turns the set into a sorted list of query targets. When override is
// non-empty it replaces the default types (types seen in a zone file are still
// added). Apex NS and SOA are never included: they are checked separately.
func (s Set) Targets(zone string, override []uint16) []Target {
	zone = dns.CanonicalName(zone)
	out := make([]Target, 0, len(s))
	for name, seen := range s {
		types := make(map[uint16]bool)
		base := override
		if len(base) == 0 {
			base = DefaultTypes
		}
		for _, t := range base {
			types[t] = true
		}
		if len(override) == 0 && strings.HasPrefix(name, "_") {
			for _, t := range underscoreTypes {
				types[t] = true
			}
		}
		for t := range seen {
			types[t] = true
		}
		for t := range skipTypes {
			delete(types, t)
		}
		if name == zone {
			delete(types, dns.TypeSOA)
			delete(types, dns.TypeNS)
		}
		list := make([]uint16, 0, len(types))
		for t := range types {
			list = append(list, t)
		}
		sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
		out = append(out, Target{Name: name, Types: list})
	}
	sort.Slice(out, func(i, j int) bool { return Less(zone, out[i].Name, out[j].Name) })
	return out
}

// Less orders names with the apex first, then by reversed labels so that
// related names sit together (example.com., www.example.com., a.www.example.com.).
func Less(zone, a, b string) bool {
	if a == b {
		return false
	}
	if a == zone {
		return true
	}
	if b == zone {
		return false
	}
	la, lb := dns.SplitDomainName(a), dns.SplitDomainName(b)
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if la[i] != lb[j] {
			return la[i] < lb[j]
		}
	}
	return len(la) < len(lb)
}

// ParseTypes converts names like "A,aaaa,TXT" into type codes.
func ParseTypes(list []string) ([]uint16, error) {
	var out []uint16
	for _, s := range list {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		t, ok := dns.StringToType[s]
		if !ok {
			return nil, fmt.Errorf("unknown record type %q", s)
		}
		out = append(out, t)
	}
	return out, nil
}
