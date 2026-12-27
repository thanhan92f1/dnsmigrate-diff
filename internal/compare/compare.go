// Package compare queries every server of every nameserver group and compares
// what they serve: RRsets per name and type, apex NS, SOA serials and DNSSEC.
// The first group is the baseline (normally the current provider).
package compare

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/thanhan92f1/dnsmigrate-diff/internal/names"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/normalize"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/probe"
)

// Severity of a finding.
type Severity string

// Severities, from most to least serious.
const (
	Critical   Severity = "critical"
	Difference Severity = "difference"
	Warning    Severity = "warning"
	Info       Severity = "info"
)

// Rank orders severities (lower is more serious).
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 0
	case Difference:
		return 1
	case Warning:
		return 2
	}
	return 3
}

// Finding kinds.
const (
	KindMissing           = "missing"
	KindExtra             = "extra"
	KindDifferent         = "different"
	KindCNAMEConflict     = "cname-conflict"
	KindExistence         = "nxdomain-vs-nodata"
	KindTTL               = "ttl"
	KindGroupInconsistent = "group-inconsistent"
	KindQueryError        = "query-error"
	KindLame              = "lame"
	KindNoServers         = "no-usable-servers"
	KindNSMismatch        = "ns-mismatch"
	KindSOASerial         = "soa-serial-drift"
	KindSOAMinimum        = "soa-minimum"
	KindDNSSEC            = "dnssec"
)

// Finding is one detected difference or problem.
type Finding struct {
	Severity Severity `json:"severity"`
	Kind     string   `json:"kind"`
	Name     string   `json:"name,omitempty"`
	Type     string   `json:"type,omitempty"`
	// Group is the group the finding is about (the compared group for
	// cross-group findings).
	Group   string `json:"group,omitempty"`
	Server  string `json:"server,omitempty"`
	Message string `json:"message"`
	// Baseline and Values hold the rendered answers of the baseline group and
	// of Group (or, for intra-group findings, per-server answers in Details).
	Baseline []string `json:"baseline,omitempty"`
	Values   []string `json:"values,omitempty"`
	Details  []string `json:"details,omitempty"`
}

// Group is a named set of nameservers that should serve the same zone.
type Group struct {
	Name    string
	Servers []probe.Server
	// ExpectNS is the apex NS set this group should publish (canonical names).
	// Empty disables the check.
	ExpectNS []string
}

// ParentDS describes the DS RRset at the parent zone.
type ParentDS struct {
	// Known is false when the DS RRset could not be determined.
	Known   bool
	Records []*dns.DS
	Err     error
}

// Querier is implemented by probe.Client.
type Querier interface {
	Query(ctx context.Context, srv probe.Server, name string, qtype uint16, dnssec bool) probe.Response
}

// Config describes one comparison run.
type Config struct {
	Zone        string
	Groups      []Group
	Targets     []names.Target
	Client      Querier
	Concurrency int
	ParentDS    ParentDS
	IgnoreTTL   bool
}

// ServerSummary describes one server in the report.
type ServerSummary struct {
	Host    string `json:"host"`
	Address string `json:"address"`
	Serial  uint32 `json:"soa_serial,omitempty"`
	Lame    bool   `json:"lame"`
	Error   string `json:"error,omitempty"`
	Signed  bool   `json:"dnssec_signed"`
}

// GroupSummary describes one group in the report.
type GroupSummary struct {
	Name    string          `json:"name"`
	Servers []ServerSummary `json:"servers"`
	NS      []string        `json:"apex_ns,omitempty"`
	DNSSEC  string          `json:"dnssec"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical   int  `json:"critical"`
	Difference int  `json:"difference"`
	Warning    int  `json:"warning"`
	Info       int  `json:"info"`
	Equivalent bool `json:"equivalent"`
}

// Report is the result of a run.
type Report struct {
	Zone         string         `json:"zone"`
	Generated    time.Time      `json:"generated"`
	Groups       []GroupSummary `json:"groups"`
	ParentDS     string         `json:"parent_ds"`
	NamesChecked int            `json:"names_checked"`
	Queries      int            `json:"queries"`
	Findings     []Finding      `json:"findings"`
	Summary      Summary        `json:"summary"`
}

// Count recomputes the summary. Warnings make the result non-equivalent only
// when strict is true.
func (r *Report) Count(strict bool) {
	s := Summary{}
	for _, f := range r.Findings {
		switch f.Severity {
		case Critical:
			s.Critical++
		case Difference:
			s.Difference++
		case Warning:
			s.Warning++
		default:
			s.Info++
		}
	}
	s.Equivalent = s.Critical == 0 && s.Difference == 0 && (!strict || s.Warning == 0)
	r.Summary = s
}

// ErrBaselineUnusable is returned when no server of the baseline group answers
// authoritatively for the zone, so nothing can be compared.
var ErrBaselineUnusable = errors.New("no server of the baseline group answers authoritatively for the zone")

type key struct {
	name  string
	qtype uint16
	group int
	srv   int
}

type serverState struct {
	srv   probe.Server
	lame  bool
	err   string
	soa   *dns.SOA
	ns    normalize.Set
	keys  []*dns.DNSKEY
	nsErr bool
}

type run struct {
	cfg      Config
	zone     string
	servers  [][]*serverState
	results  map[key]probe.Response
	findings []Finding
	queries  int
}

// Run executes the comparison.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	if len(cfg.Groups) < 2 {
		return nil, errors.New("at least two nameserver groups are required")
	}
	for _, g := range cfg.Groups {
		if len(g.Servers) == 0 {
			return nil, fmt.Errorf("group %q has no servers", g.Name)
		}
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	}
	r := &run{cfg: cfg, zone: dns.CanonicalName(cfg.Zone), results: map[key]probe.Response{}}
	r.probeApex(ctx)
	if !r.usable(0) {
		return nil, ErrBaselineUnusable
	}
	r.queryTargets(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.checkApex()
	r.checkDNSSEC()
	for _, t := range cfg.Targets {
		r.checkName(t)
	}

	rep := &Report{
		Zone:         r.zone,
		Generated:    time.Now().UTC(),
		NamesChecked: len(cfg.Targets),
		Queries:      r.queries,
		Findings:     r.findings,
		ParentDS:     describeDS(cfg.ParentDS),
	}
	for gi, g := range cfg.Groups {
		gs := GroupSummary{Name: g.Name, DNSSEC: r.describeDNSSEC(gi)}
		gs.NS = r.groupNS(gi)
		for _, st := range r.servers[gi] {
			ss := ServerSummary{Host: st.srv.Host, Address: st.srv.Addr, Lame: st.lame, Error: st.err, Signed: len(st.keys) > 0}
			if st.soa != nil {
				ss.Serial = st.soa.Serial
			}
			gs.Servers = append(gs.Servers, ss)
		}
		rep.Groups = append(rep.Groups, gs)
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() < b.Severity.Rank()
		}
		if a.Name != b.Name {
			if a.Name == "" || b.Name == "" {
				return a.Name == ""
			}
			return names.Less(r.zone, a.Name, b.Name)
		}
		return a.Type < b.Type
	})
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	rep.Count(false)
	return rep, nil
}

func (r *run) add(f Finding) {
	r.findings = append(r.findings, f)
}

// parallel runs fn for every index in [0,n) with bounded concurrency.
func (r *run) parallel(ctx context.Context, n int, fn func(i int)) {
	sem := make(chan struct{}, r.cfg.Concurrency)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
	r.queries += n
}

// probeApex asks every server for SOA, NS and DNSKEY at the apex and marks lame servers.
func (r *run) probeApex(ctx context.Context) {
	type job struct{ g, s int }
	var jobs []job
	r.servers = make([][]*serverState, len(r.cfg.Groups))
	for gi, g := range r.cfg.Groups {
		for si, srv := range g.Servers {
			r.servers[gi] = append(r.servers[gi], &serverState{srv: srv})
			jobs = append(jobs, job{gi, si})
		}
	}
	qtypes := []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeDNSKEY}
	resps := make([]probe.Response, len(jobs)*len(qtypes))
	r.parallel(ctx, len(resps), func(i int) {
		j := jobs[i/len(qtypes)]
		qt := qtypes[i%len(qtypes)]
		resps[i] = r.cfg.Client.Query(ctx, r.cfg.Groups[j.g].Servers[j.s], r.zone, qt, qt == dns.TypeDNSKEY)
	})
	for ji, j := range jobs {
		st := r.servers[j.g][j.s]
		soa, ns, keys := resps[ji*3], resps[ji*3+1], resps[ji*3+2]
		switch {
		case soa.State == probe.StateError:
			st.lame, st.err = true, soa.Err.Error()
		case !soa.AA:
			st.lame, st.err = true, "not authoritative for the zone (AA bit clear)"
		case soa.State != probe.StateData:
			st.lame, st.err = true, "no SOA record at the zone apex"
		default:
			if s, ok := soa.Records[0].(*dns.SOA); ok {
				st.soa = s
			}
		}
		if st.lame {
			sev := Critical
			if j.g == 0 {
				sev = Warning
			}
			r.add(Finding{Severity: sev, Kind: KindLame, Group: r.cfg.Groups[j.g].Name, Server: st.srv.Label(),
				Message: "lame server: " + st.err + "; excluded from the comparison"})
			continue
		}
		if ns.State == probe.StateData {
			st.ns = normalize.NewSet(ns.Records)
		} else {
			st.nsErr = true
		}
		if keys.State == probe.StateError {
			r.add(Finding{Severity: Difference, Kind: KindQueryError, Name: r.zone, Type: "DNSKEY",
				Group: r.cfg.Groups[j.g].Name, Server: st.srv.Label(),
				Message: "DNSKEY query failed, DNSSEC state of this server is unknown: " + keys.Err.Error()})
		}
		if keys.State == probe.StateData {
			for _, rr := range keys.Records {
				if k, ok := rr.(*dns.DNSKEY); ok {
					st.keys = append(st.keys, k)
				}
			}
		}
	}
	for gi, g := range r.cfg.Groups {
		if gi > 0 && !r.usable(gi) {
			r.add(Finding{Severity: Critical, Kind: KindNoServers, Group: g.Name,
				Message: "no server in this group answers authoritatively for the zone; delegating to it would break resolution"})
		}
	}
}

func (r *run) usable(gi int) bool {
	for _, st := range r.servers[gi] {
		if !st.lame {
			return true
		}
	}
	return false
}

// queryTargets queries every target name and type at every usable server.
func (r *run) queryTargets(ctx context.Context) {
	var keys []key
	for _, t := range r.cfg.Targets {
		for _, qt := range t.Types {
			for gi := range r.cfg.Groups {
				for si, st := range r.servers[gi] {
					if !st.lame {
						keys = append(keys, key{t.Name, qt, gi, si})
					}
				}
			}
		}
	}
	resps := make([]probe.Response, len(keys))
	r.parallel(ctx, len(keys), func(i int) {
		k := keys[i]
		resps[i] = r.cfg.Client.Query(ctx, r.cfg.Groups[k.group].Servers[k.srv], k.name, k.qtype, false)
	})
	for i, k := range keys {
		r.results[k] = resps[i]
	}
}

// answer is the comparable outcome of one server for one question.
type answer struct {
	state probe.State
	set   normalize.Set
	ttl   uint32
	err   string
}

func toAnswer(resp probe.Response) answer {
	a := answer{state: resp.State}
	switch resp.State {
	case probe.StateData:
		a.set = normalize.NewSet(resp.Records)
		a.ttl = normalize.MinTTL(resp.Records)
	case probe.StateCNAME:
		a.set = normalize.Set{normalize.Name(resp.CNAME.Target)}
		a.ttl = resp.CNAME.Hdr.Ttl
	case probe.StateReferral:
		a.set = normalize.NewSet(resp.Referral)
	case probe.StateError:
		a.err = resp.Err.Error()
	}
	return a
}

func (a answer) key() string {
	return fmt.Sprintf("%d|%s", a.state, a.set.Key())
}

func (a answer) empty() bool {
	return a.state == probe.StateNoData || a.state == probe.StateNXDomain
}

// render produces display lines for an answer.
func (a answer) render(qtype uint16) []string {
	t := dns.TypeToString[qtype]
	switch a.state {
	case probe.StateData:
		out := make([]string, len(a.set))
		for i, v := range a.set {
			out[i] = t + " " + v
		}
		return out
	case probe.StateCNAME:
		return []string{"CNAME " + a.set[0]}
	case probe.StateReferral:
		out := make([]string, len(a.set))
		for i, v := range a.set {
			out[i] = "delegated: NS " + v
		}
		return out
	case probe.StateNoData:
		return []string{"(no " + t + " records)"}
	case probe.StateNXDomain:
		return []string{"(NXDOMAIN)"}
	}
	return []string{"(error: " + a.err + ")"}
}

// groupAnswer reduces the answers of one group's servers to a representative
// answer, reporting servers that disagree with each other.
func (r *run) groupAnswer(name string, qtype uint16, gi int) (answer, bool) {
	var answers []answer
	var labels []string
	for si, st := range r.servers[gi] {
		if st.lame {
			continue
		}
		resp, ok := r.results[key{name, qtype, gi, si}]
		if !ok {
			continue
		}
		a := toAnswer(resp)
		if a.state == probe.StateError {
			r.add(Finding{Severity: Difference, Kind: KindQueryError, Name: name, Type: dns.TypeToString[qtype],
				Group: r.cfg.Groups[gi].Name, Server: st.srv.Label(), Message: "query failed: " + a.err})
			continue
		}
		answers = append(answers, a)
		labels = append(labels, st.srv.Label())
	}
	if len(answers) == 0 {
		return answer{}, false
	}
	counts := map[string]int{}
	best := 0
	for i, a := range answers {
		counts[a.key()]++
		if counts[a.key()] > counts[answers[best].key()] {
			best = i
		}
	}
	if len(counts) > 1 {
		var details []string
		for i, a := range answers {
			details = append(details, labels[i]+": "+strings.Join(a.render(qtype), ", "))
		}
		r.add(Finding{Severity: Difference, Kind: KindGroupInconsistent, Name: name, Type: dns.TypeToString[qtype],
			Group: r.cfg.Groups[gi].Name, Details: details,
			Message: "servers in this group give different answers"})
	}
	return answers[best], true
}

// checkName compares one owner name across groups.
func (r *run) checkName(t names.Target) {
	hasCNAMEType := false
	for _, qt := range t.Types {
		if qt == dns.TypeCNAME {
			hasCNAMEType = true
		}
	}
	for _, qt := range t.Types {
		reps := make([]answer, len(r.cfg.Groups))
		ok := make([]bool, len(r.cfg.Groups))
		for gi := range r.cfg.Groups {
			reps[gi], ok[gi] = r.groupAnswer(t.Name, qt, gi)
		}
		if !ok[0] {
			continue
		}
		for gi := 1; gi < len(r.cfg.Groups); gi++ {
			if !ok[gi] {
				continue
			}
			base, other := reps[0], reps[gi]
			// An alias answer to a non-CNAME query is reported once, by the
			// CNAME query, unless the other side has real data of the type.
			if hasCNAMEType && qt != dns.TypeCNAME && aliasOnly(base, other) {
				continue
			}
			r.compareAnswers(t.Name, qt, r.cfg.Groups[gi].Name, base, other)
		}
	}
	r.checkCoexistence(t)
}

// aliasOnly reports whether at least one side is a CNAME redirect and the other
// side is a CNAME redirect too or has no records.
func aliasOnly(a, b answer) bool {
	aliasOrEmpty := func(x answer) bool { return x.state == probe.StateCNAME || x.empty() }
	return (a.state == probe.StateCNAME || b.state == probe.StateCNAME) && aliasOrEmpty(a) && aliasOrEmpty(b)
}

func (r *run) compareAnswers(name string, qtype uint16, group string, base, other answer) {
	f := Finding{Name: name, Type: dns.TypeToString[qtype], Group: group,
		Baseline: base.render(qtype), Values: other.render(qtype)}
	switch {
	case base.key() == other.key():
		if !r.cfg.IgnoreTTL && (base.state == probe.StateData || base.state == probe.StateCNAME) && base.ttl != other.ttl {
			f.Severity, f.Kind = Warning, KindTTL
			f.Message = fmt.Sprintf("same records, TTL differs: %d at baseline, %d here", base.ttl, other.ttl)
			f.Baseline, f.Values = nil, nil
			r.add(f)
		}
		return
	case base.empty() && other.empty():
		f.Severity, f.Kind = Warning, KindExistence
		f.Message = "both groups have no records, but one says the name does not exist (NXDOMAIN) and the other says it exists (NODATA)"
	case other.empty():
		f.Severity, f.Kind = Difference, KindMissing
		f.Message = "served by the baseline but missing here"
	case base.empty():
		f.Severity, f.Kind = Difference, KindExtra
		f.Message = "not served by the baseline but present here"
	case (base.state == probe.StateCNAME) != (other.state == probe.StateCNAME) &&
		(base.state == probe.StateData || other.state == probe.StateData):
		f.Severity, f.Kind = Difference, KindCNAMEConflict
		if base.state == probe.StateCNAME {
			f.Message = "baseline answers with a CNAME, this group with " + f.Type + " data (flattened alias?)"
		} else {
			f.Message = "baseline answers with " + f.Type + " data, this group with a CNAME"
		}
	default:
		f.Severity, f.Kind = Difference, KindDifferent
		if base.state == probe.StateData && other.state == probe.StateData {
			removed, added := base.set.Diff(other.set)
			f.Message = fmt.Sprintf("records differ: %d only at baseline, %d only here", len(removed), len(added))
		} else {
			f.Message = "answers differ"
		}
	}
	r.add(f)
}

// checkCoexistence reports servers that publish a CNAME together with other
// data at the same name, or a CNAME at the apex: both are invalid (RFC 1034 3.6.2).
func (r *run) checkCoexistence(t names.Target) {
	for gi := range r.cfg.Groups {
		for si, st := range r.servers[gi] {
			if st.lame {
				continue
			}
			c, ok := r.results[key{t.Name, dns.TypeCNAME, gi, si}]
			if !ok || c.State != probe.StateData {
				continue
			}
			var others []string
			if t.Name == r.zone {
				others = append(others, "SOA", "NS")
			}
			for _, qt := range t.Types {
				if qt == dns.TypeCNAME {
					continue
				}
				if resp, ok := r.results[key{t.Name, qt, gi, si}]; ok && resp.State == probe.StateData {
					others = append(others, dns.TypeToString[qt])
				}
			}
			if len(others) == 0 {
				continue
			}
			r.add(Finding{Severity: Difference, Kind: KindCNAMEConflict, Name: t.Name, Type: "CNAME",
				Group: r.cfg.Groups[gi].Name, Server: st.srv.Label(),
				Message: "CNAME published together with other data (" + strings.Join(others, ", ") + "); resolvers will behave unpredictably"})
		}
	}
}

// groupNS returns the most common apex NS set of a group.
func (r *run) groupNS(gi int) []string {
	counts := map[string]int{}
	var best normalize.Set
	bestN := 0
	for _, st := range r.servers[gi] {
		if st.lame || st.nsErr {
			continue
		}
		k := st.ns.Key()
		counts[k]++
		if counts[k] > bestN {
			best, bestN = st.ns, counts[k]
		}
	}
	return best
}

// checkApex compares apex NS sets with the intended delegation and SOA serials/minimum.
func (r *run) checkApex() {
	var baseMin uint32
	baseMinKnown := false
	for gi, g := range r.cfg.Groups {
		var serials []string
		distinct := map[uint32]bool{}
		nsSets := map[string]bool{}
		var nsDetails []string
		var minimum uint32
		minKnown := false
		for _, st := range r.servers[gi] {
			if st.lame {
				continue
			}
			if st.soa != nil {
				serials = append(serials, fmt.Sprintf("%s: %d", st.srv.Label(), st.soa.Serial))
				distinct[st.soa.Serial] = true
				if !minKnown {
					minimum, minKnown = st.soa.Minttl, true
				}
			}
			if st.nsErr {
				r.add(Finding{Severity: Difference, Kind: KindNSMismatch, Name: r.zone, Type: "NS", Group: g.Name,
					Server: st.srv.Label(), Message: "server does not return the apex NS RRset"})
				continue
			}
			nsSets[st.ns.Key()] = true
			nsDetails = append(nsDetails, st.srv.Label()+": "+strings.Join(st.ns, " "))
		}
		if len(distinct) > 1 {
			r.add(Finding{Severity: Warning, Kind: KindSOASerial, Name: r.zone, Type: "SOA", Group: g.Name, Details: serials,
				Message: "SOA serials differ between servers of this group (a secondary may be lagging behind)"})
		}
		if len(nsSets) > 1 {
			r.add(Finding{Severity: Difference, Kind: KindGroupInconsistent, Name: r.zone, Type: "NS", Group: g.Name,
				Details: nsDetails, Message: "servers in this group publish different apex NS sets"})
		}
		if gi == 0 {
			baseMin, baseMinKnown = minimum, minKnown
		} else if minKnown && baseMinKnown && minimum != baseMin {
			r.add(Finding{Severity: Warning, Kind: KindSOAMinimum, Name: r.zone, Type: "SOA", Group: g.Name,
				Message: fmt.Sprintf("negative-caching TTL (SOA minimum) differs: %d at baseline, %d here", baseMin, minimum)})
		}
		if len(g.ExpectNS) > 0 {
			got := normalize.Set(r.groupNS(gi))
			if len(got) == 0 {
				continue
			}
			want := make(normalize.Set, 0, len(g.ExpectNS))
			for _, n := range g.ExpectNS {
				want = append(want, normalize.Name(n))
			}
			sort.Strings(want)
			if !got.Equal(want) {
				removed, added := want.Diff(got)
				sev := Difference
				if gi == 0 {
					sev = Warning
				}
				msg := "apex NS set does not match the intended delegation"
				if len(removed) > 0 {
					msg += "; missing: " + strings.Join(removed, " ")
				}
				if len(added) > 0 {
					msg += "; unexpected: " + strings.Join(added, " ")
				}
				r.add(Finding{Severity: sev, Kind: KindNSMismatch, Name: r.zone, Type: "NS", Group: g.Name,
					Baseline: prefix("NS ", want), Values: prefix("NS ", got), Message: msg})
			}
		}
	}
}

func prefix(p string, list []string) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = p + v
	}
	return out
}

// groupSigned returns (signed servers, usable servers, keys of the first signed server... all keys).
func (r *run) groupSigned(gi int) (signed, total int, keys []*dns.DNSKEY) {
	seen := map[string]bool{}
	for _, st := range r.servers[gi] {
		if st.lame {
			continue
		}
		total++
		if len(st.keys) > 0 {
			signed++
		}
		for _, k := range st.keys {
			id := fmt.Sprintf("%d/%d/%s", k.Flags, k.Algorithm, k.PublicKey)
			if !seen[id] {
				seen[id] = true
				keys = append(keys, k)
			}
		}
	}
	return signed, total, keys
}

// matchDS reports whether any key matches any parent DS record, and whether
// any DS digest type could be checked at all.
func matchDS(keys []*dns.DNSKEY, ds []*dns.DS) (matched, checkable bool) {
	for _, d := range ds {
		for _, k := range keys {
			if k.KeyTag() != d.KeyTag || k.Algorithm != d.Algorithm {
				continue
			}
			computed := k.ToDS(d.DigestType)
			if computed == nil {
				continue
			}
			checkable = true
			if strings.EqualFold(computed.Digest, d.Digest) {
				return true, true
			}
		}
		switch d.DigestType {
		case dns.SHA1, dns.SHA256, dns.SHA384:
			checkable = true
		}
	}
	return false, checkable
}

func (r *run) checkDNSSEC() {
	pds := r.cfg.ParentDS
	baseSigned, baseTotal, _ := r.groupSigned(0)
	for gi, g := range r.cfg.Groups {
		signed, total, keys := r.groupSigned(gi)
		if total == 0 {
			continue
		}
		sev := Critical
		if gi == 0 {
			sev = Warning
		}
		if signed > 0 && signed < total {
			s := Difference
			if pds.Known && len(pds.Records) > 0 {
				s = Critical
			}
			r.add(Finding{Severity: s, Kind: KindDNSSEC, Name: r.zone, Type: "DNSKEY", Group: g.Name,
				Message: fmt.Sprintf("only %d of %d servers serve a DNSKEY RRset", signed, total)})
		}
		switch {
		case pds.Known && len(pds.Records) > 0 && signed == 0:
			r.add(Finding{Severity: sev, Kind: KindDNSSEC, Name: r.zone, Type: "DS", Group: g.Name,
				Message: "the parent zone publishes DS records but this group serves the zone unsigned: validating resolvers will return SERVFAIL once the delegation points here (remove the DS first, or sign the zone)"})
		case pds.Known && len(pds.Records) > 0:
			matched, checkable := matchDS(keys, pds.Records)
			switch {
			case matched:
			case checkable:
				r.add(Finding{Severity: sev, Kind: KindDNSSEC, Name: r.zone, Type: "DS", Group: g.Name,
					Message: "no DNSKEY served by this group matches a DS record at the parent: validation will fail once the delegation points here (publish the new KSK's DS first, or import the old KSK)"})
			default:
				r.add(Finding{Severity: Warning, Kind: KindDNSSEC, Name: r.zone, Type: "DS", Group: g.Name,
					Message: "parent DS records use digest types this tool cannot verify; check the DS/DNSKEY match manually"})
			}
		case gi > 0 && baseSigned > 0 && baseSigned == baseTotal && signed == 0:
			msg := "the baseline serves a signed zone but this group does not"
			if pds.Known {
				msg += "; the parent has no DS, so resolution keeps working but DNSSEC protection is lost"
			} else {
				msg += "; the parent DS RRset is unknown: verify at the registrar that no DS is published before switching"
			}
			r.add(Finding{Severity: Warning, Kind: KindDNSSEC, Name: r.zone, Type: "DNSKEY", Group: g.Name, Message: msg})
		}
	}
	if !pds.Known && (baseSigned > 0 || r.anySigned()) {
		msg := "could not determine the parent DS RRset"
		if pds.Err != nil {
			msg += ": " + pds.Err.Error()
		}
		r.add(Finding{Severity: Warning, Kind: KindDNSSEC, Name: r.zone, Type: "DS", Message: msg})
	}
}

func (r *run) anySigned() bool {
	for gi := range r.cfg.Groups {
		if s, _, _ := r.groupSigned(gi); s > 0 {
			return true
		}
	}
	return false
}

func (r *run) describeDNSSEC(gi int) string {
	signed, total, keys := r.groupSigned(gi)
	if total == 0 {
		return "unknown (no usable servers)"
	}
	if signed == 0 {
		return "unsigned"
	}
	var parts []string
	for _, k := range keys {
		role := "ZSK"
		if k.Flags&dns.SEP != 0 {
			role = "KSK"
		}
		match := ""
		if r.cfg.ParentDS.Known {
			if ok, _ := matchDS([]*dns.DNSKEY{k}, r.cfg.ParentDS.Records); ok {
				match = ", matches parent DS"
			}
		}
		parts = append(parts, fmt.Sprintf("%d alg %d %s%s", k.KeyTag(), k.Algorithm, role, match))
	}
	s := "signed: " + strings.Join(parts, "; ")
	if signed < total {
		s += fmt.Sprintf(" (only %d of %d servers)", signed, total)
	}
	return s
}

func describeDS(p ParentDS) string {
	if !p.Known {
		if p.Err != nil {
			return "unknown (" + p.Err.Error() + ")"
		}
		return "unknown"
	}
	if len(p.Records) == 0 {
		return "none (zone is not DNSSEC-delegated)"
	}
	var parts []string
	for _, d := range p.Records {
		parts = append(parts, fmt.Sprintf("%d alg %d digest %d", d.KeyTag, d.Algorithm, d.DigestType))
	}
	return "present: " + strings.Join(parts, "; ")
}
