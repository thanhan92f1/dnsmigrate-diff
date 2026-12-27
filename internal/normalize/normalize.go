// Package normalize turns DNS resource records into canonical, comparable
// strings so that two RRsets served by different providers can be compared
// semantically: record order, owner-name case, domain-name case inside RDATA,
// IPv6 notation and TXT character-string splitting do not matter.
package normalize

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Name returns the canonical (lower-case, fully qualified) form of a domain name.
func Name(s string) string {
	return dns.CanonicalName(s)
}

// RData returns a canonical text form of the record data of rr, without the
// owner name, class and TTL. Two records that are semantically identical yield
// the same string.
func RData(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return Name(v.Target)
	case *dns.NS:
		return Name(v.Ns)
	case *dns.PTR:
		return Name(v.Ptr)
	case *dns.DNAME:
		return Name(v.Target)
	case *dns.MX:
		return fmt.Sprintf("%d %s", v.Preference, Name(v.Mx))
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, Name(v.Target))
	case *dns.TXT:
		return strconv.Quote(strings.Join(v.Txt, ""))
	case *dns.SPF:
		return strconv.Quote(strings.Join(v.Txt, ""))
	case *dns.CAA:
		return fmt.Sprintf("%d %s %s", v.Flag, strings.ToLower(v.Tag), strconv.Quote(v.Value))
	case *dns.TLSA:
		return fmt.Sprintf("%d %d %d %s", v.Usage, v.Selector, v.MatchingType, strings.ToLower(v.Certificate))
	case *dns.SSHFP:
		return fmt.Sprintf("%d %d %s", v.Algorithm, v.Type, strings.ToLower(v.FingerPrint))
	case *dns.DS:
		return fmt.Sprintf("%d %d %d %s", v.KeyTag, v.Algorithm, v.DigestType, strings.ToLower(v.Digest))
	case *dns.SOA:
		return fmt.Sprintf("%s %s %d %d %d %d %d", Name(v.Ns), Name(v.Mbox), v.Serial, v.Refresh, v.Retry, v.Expire, v.Minttl)
	case *dns.NAPTR:
		return fmt.Sprintf("%d %d %s %s %s %s", v.Order, v.Preference,
			strconv.Quote(strings.ToLower(v.Flags)), strconv.Quote(v.Service), strconv.Quote(v.Regexp), Name(v.Replacement))
	}
	// Generic fallback: the presentation form without the header.
	full := rr.String()
	hdr := rr.Header().String()
	return strings.TrimSpace(strings.TrimPrefix(full, hdr))
}

// Set is a canonical, sorted, de-duplicated list of RDATA strings for one RRset.
type Set []string

// NewSet builds a Set from records. Records of every type are accepted; callers
// are expected to pass records of a single type.
func NewSet(rrs []dns.RR) Set {
	seen := make(map[string]struct{}, len(rrs))
	out := make(Set, 0, len(rrs))
	for _, rr := range rrs {
		s := RData(rr)
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Equal reports whether two sets hold the same values.
func (s Set) Equal(o Set) bool {
	if len(s) != len(o) {
		return false
	}
	for i := range s {
		if s[i] != o[i] {
			return false
		}
	}
	return true
}

// Key returns a single string that identifies the set; equal sets have equal keys.
func (s Set) Key() string {
	return strings.Join(s, "\n")
}

// Diff returns the values only present in s (removed) and only present in o (added).
func (s Set) Diff(o Set) (removed, added []string) {
	in := func(list Set, v string) bool {
		i := sort.SearchStrings(list, v)
		return i < len(list) && list[i] == v
	}
	for _, v := range s {
		if !in(o, v) {
			removed = append(removed, v)
		}
	}
	for _, v := range o {
		if !in(s, v) {
			added = append(added, v)
		}
	}
	return removed, added
}

// MinTTL returns the smallest TTL among records, or 0 when rrs is empty.
func MinTTL(rrs []dns.RR) uint32 {
	var m uint32
	for i, rr := range rrs {
		t := rr.Header().Ttl
		if i == 0 || t < m {
			m = t
		}
	}
	return m
}
