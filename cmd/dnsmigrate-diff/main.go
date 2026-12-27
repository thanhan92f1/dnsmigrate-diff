// Command dnsmigrate-diff compares what two (or more) groups of authoritative
// nameservers serve for a zone, so that a DNS provider migration or a
// multi-provider setup can be verified before the NS delegation is changed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/thanhan92f1/dnsmigrate-diff/internal/compare"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/names"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/probe"
	"github.com/thanhan92f1/dnsmigrate-diff/internal/report"
)

var version = "dev"

// Exit codes.
const (
	exitEquivalent = 0
	exitDifferent  = 1
	exitError      = 2
)

type groupFlag []string

func (g *groupFlag) String() string { return strings.Join(*g, " ") }

func (g *groupFlag) Set(v string) error {
	if !strings.Contains(v, "=") {
		return errors.New("want NAME=ns1,ns2")
	}
	*g = append(*g, v)
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

type options struct {
	zone          string
	oldNS         string
	newNS         string
	groups        groupFlag
	zoneFile      string
	axfr          bool
	namesList     string
	namesFile     string
	noCommon      bool
	selectors     string
	types         string
	expectNS      string
	resolver      string
	skipParentDS  bool
	family        string
	timeout       time.Duration
	retries       int
	concurrency   int
	rate          float64
	format        string
	output        string
	ignoreTTL     bool
	strict        bool
	showVersion   bool
	resolvConf    string
	lookup        probe.LookupFunc
	parentDSCheck func(ctx context.Context, c *probe.Client, resolver, zone string) ([]*dns.DS, error)
}

func newFlagSet(o *options, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("dnsmigrate-diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.zone, "zone", "", "zone to compare, e.g. example.com (required)")
	fs.StringVar(&o.oldNS, "old", "", "baseline nameservers (current provider), comma separated: host, host:port or IP")
	fs.StringVar(&o.newNS, "new", "", "nameservers to compare against the baseline (new provider), comma separated")
	fs.Var(&o.groups, "group", "additional group as NAME=ns1,ns2 (repeatable); without --old the first --group is the baseline")
	fs.StringVar(&o.zoneFile, "zone-file", "", "read owner names and types from this RFC 1035 zone file")
	fs.BoolVar(&o.axfr, "axfr", false, "read owner names and types by AXFR from the baseline servers")
	fs.StringVar(&o.namesList, "names", "", "extra names or labels to check, comma separated (\"@\" is the apex)")
	fs.StringVar(&o.namesFile, "names-file", "", "file with extra names or labels, one per line")
	fs.BoolVar(&o.noCommon, "no-common", false, "do not add the built-in list of common labels (www, mail, _dmarc, ...)")
	fs.StringVar(&o.selectors, "dkim-selectors", strings.Join(names.DefaultSelectors, ","), "DKIM selectors to check as <selector>._domainkey")
	fs.StringVar(&o.types, "types", "", "record types to query for every name instead of the defaults (A,AAAA,CNAME,MX,TXT,CAA)")
	fs.StringVar(&o.expectNS, "expect-ns", "", "apex NS set the compared groups must publish (default: the host names given for each group)")
	fs.StringVar(&o.resolver, "resolver", "", "recursive resolver used to look up the parent DS RRset (default: first resolver in /etc/resolv.conf)")
	fs.BoolVar(&o.skipParentDS, "skip-parent-ds", false, "do not look up the parent DS RRset")
	fs.StringVar(&o.family, "ip-family", "4", "address family for nameserver host names: 4, 6 or both")
	fs.DurationVar(&o.timeout, "timeout", 3*time.Second, "timeout per query")
	fs.IntVar(&o.retries, "retries", 1, "extra UDP attempts before falling back to TCP")
	fs.IntVar(&o.concurrency, "concurrency", 16, "maximum queries in flight")
	fs.Float64Var(&o.rate, "rate", 20, "maximum queries per second per server address (0 = unlimited)")
	fs.StringVar(&o.format, "format", "text", "output format: text, json or markdown")
	fs.StringVar(&o.output, "output", "", "write the report to this file instead of standard output")
	fs.BoolVar(&o.ignoreTTL, "ignore-ttl", false, "do not report TTL differences")
	fs.BoolVar(&o.strict, "strict", false, "treat warnings as differences for the exit code")
	fs.BoolVar(&o.showVersion, "version", false, "print the version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, `Usage: dnsmigrate-diff --zone example.com --old ns1.old.example,ns2.old.example --new a.new.example,b.new.example [options]

Queries every name and type directly at every nameserver (non-recursive) and
compares the answers. Exit status: 0 equivalent, 1 differences found, 2 error.

Options:
`)
		fs.PrintDefaults()
	}
	return fs
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}

// run is the testable entry point. o may pre-set hooks (lookup functions).
func run(ctx context.Context, args []string, stdout, stderr io.Writer, o *options) int {
	if o == nil {
		o = &options{}
	}
	fs := newFlagSet(o, stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitEquivalent
		}
		return exitError
	}
	if o.showVersion {
		fmt.Fprintln(stdout, "dnsmigrate-diff", version)
		return exitEquivalent
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return exitError
	}
	rep, err := execute(ctx, o, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	out := stdout
	if o.output != "" {
		f, err := os.Create(o.output)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return exitError
		}
		defer f.Close()
		out = f
	}
	if err := report.Write(out, rep, o.format); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
	if rep.Summary.Equivalent {
		return exitEquivalent
	}
	return exitDifferent
}

type groupSpec struct {
	name  string
	specs []string
}

func (o *options) groupSpecs() ([]groupSpec, error) {
	var gs []groupSpec
	if o.oldNS != "" {
		gs = append(gs, groupSpec{"old", splitList(o.oldNS)})
	}
	if o.newNS != "" {
		gs = append(gs, groupSpec{"new", splitList(o.newNS)})
	}
	for _, g := range o.groups {
		name, list, _ := strings.Cut(g, "=")
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("--group %q: empty name", g)
		}
		gs = append(gs, groupSpec{name, splitList(list)})
	}
	seen := map[string]bool{}
	for _, g := range gs {
		if seen[g.name] {
			return nil, fmt.Errorf("group name %q used twice", g.name)
		}
		seen[g.name] = true
		if len(g.specs) == 0 {
			return nil, fmt.Errorf("group %q has no servers", g.name)
		}
	}
	if len(gs) < 2 {
		return nil, errors.New("need at least two nameserver groups (--old and --new, or --group)")
	}
	return gs, nil
}

// expectedNS derives the intended apex NS set of a group from the host names
// given for it (IP literals are skipped).
func expectedNS(specs []string) []string {
	var out []string
	for _, s := range specs {
		host, _, err := probe.SplitSpec(s)
		if err != nil || net.ParseIP(host) != nil {
			continue
		}
		out = append(out, dns.CanonicalName(host))
	}
	return out
}

func execute(ctx context.Context, o *options, stderr io.Writer) (*compare.Report, error) {
	if strings.TrimSpace(o.zone) == "" {
		return nil, errors.New("--zone is required")
	}
	zone := dns.CanonicalName(strings.TrimSpace(o.zone))
	if _, ok := dns.IsDomainName(zone); !ok {
		return nil, fmt.Errorf("invalid zone name %q", o.zone)
	}
	switch o.format {
	case report.FormatText, report.FormatJSON, report.FormatMarkdown, "md":
	default:
		return nil, fmt.Errorf("unknown format %q (want text, json or markdown)", o.format)
	}
	family := probe.Family(o.family)
	switch family {
	case probe.FamilyV4, probe.FamilyV6, probe.FamilyBoth:
	default:
		return nil, fmt.Errorf("--ip-family must be 4, 6 or both, not %q", o.family)
	}
	specs, err := o.groupSpecs()
	if err != nil {
		return nil, err
	}
	override, err := names.ParseTypes(splitList(o.types))
	if err != nil {
		return nil, err
	}

	client := &probe.Client{Timeout: o.timeout, Retries: o.retries, Rate: o.rate}
	var groups []compare.Group
	for i, gs := range specs {
		servers, err := probe.Resolve(ctx, gs.specs, family, o.lookup)
		if err != nil {
			return nil, fmt.Errorf("group %s: %w", gs.name, err)
		}
		g := compare.Group{Name: gs.name, Servers: servers, ExpectNS: expectedNS(gs.specs)}
		if i > 0 && o.expectNS != "" {
			g.ExpectNS = splitList(o.expectNS)
		}
		groups = append(groups, g)
	}

	set := names.Set{}
	set.Add(zone, zone, 0)
	if o.zoneFile != "" {
		f, err := os.Open(o.zoneFile)
		if err != nil {
			return nil, err
		}
		_, err = set.FromZoneFile(zone, f, o.zoneFile)
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	if o.axfr {
		var lastErr error
		ok := false
		for _, s := range groups[0].Servers {
			if _, err := set.FromAXFR(zone, s.Addr, o.timeout*3); err != nil {
				lastErr = err
				continue
			}
			ok = true
			break
		}
		if !ok {
			fmt.Fprintf(stderr, "warning: AXFR failed, continuing with the other name sources: %v\n", lastErr)
		}
	}
	set.AddLabels(zone, splitList(o.namesList))
	if o.namesFile != "" {
		f, err := os.Open(o.namesFile)
		if err != nil {
			return nil, err
		}
		list, err := names.ReadList(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		set.AddLabels(zone, list)
	}
	if !o.noCommon {
		set.AddCommon(zone, splitList(o.selectors))
	}

	pds := compare.ParentDS{}
	if !o.skipParentDS {
		resolver := o.resolver
		if resolver == "" {
			resolver = defaultResolver(o.resolvConf)
		}
		if resolver == "" {
			pds.Err = errors.New("no recursive resolver configured (use --resolver)")
		} else {
			if _, _, err := net.SplitHostPort(resolver); err != nil {
				resolver = net.JoinHostPort(resolver, "53")
			}
			lookup := o.parentDSCheck
			if lookup == nil {
				lookup = func(ctx context.Context, c *probe.Client, resolver, zone string) ([]*dns.DS, error) {
					return c.LookupDS(ctx, resolver, zone)
				}
			}
			ds, err := lookup(ctx, client, resolver, zone)
			if err != nil {
				pds.Err = err
			} else {
				pds.Known, pds.Records = true, ds
			}
		}
	} else {
		pds.Err = errors.New("lookup skipped (--skip-parent-ds)")
	}

	rep, err := compare.Run(ctx, compare.Config{
		Zone:        zone,
		Groups:      groups,
		Targets:     set.Targets(zone, override),
		Client:      client,
		Concurrency: o.concurrency,
		ParentDS:    pds,
		IgnoreTTL:   o.ignoreTTL,
	})
	if err != nil {
		return nil, err
	}
	rep.Queries = int(client.Queries())
	rep.Count(o.strict)
	return rep, nil
}

func defaultResolver(path string) string {
	if path == "" {
		path = "/etc/resolv.conf"
	}
	cfg, err := dns.ClientConfigFromFile(path)
	if err != nil || len(cfg.Servers) == 0 {
		return ""
	}
	return net.JoinHostPort(cfg.Servers[0], cfg.Port)
}
