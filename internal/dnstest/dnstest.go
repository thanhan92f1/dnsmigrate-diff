// Package dnstest runs small in-process authoritative DNS servers for tests.
package dnstest

import (
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Options tweak the behaviour of a test server.
type Options struct {
	// Refuse answers every query with REFUSED (a lame server).
	Refuse bool
	// NoAA clears the authoritative answer bit on every reply.
	NoAA bool
	// TruncateUDP sets TC and drops the answer for UDP replies with more than
	// this many answer records (0 disables).
	TruncateUDP int
	// Recursive makes the server answer every question it has data for,
	// regardless of zone (used to stand in for a recursive resolver).
	Recursive bool
}

// Server is a running test server.
type Server struct {
	Addr string

	mu      sync.Mutex
	records map[string][]dns.RR
	apex    string
	opts    Options
	udp     *dns.Server
	tcp     *dns.Server
	queries int
}

// Start parses zone (master file text with $ORIGIN) and serves it on
// 127.0.0.1 over UDP and TCP on the same random port. The server is shut down
// when the test ends.
func Start(t testing.TB, origin, zone string, opts Options) *Server {
	t.Helper()
	s := &Server{records: map[string][]dns.RR{}, apex: dns.CanonicalName(origin), opts: opts}
	zp := dns.NewZoneParser(strings.NewReader(zone), s.apex, "test")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		n := dns.CanonicalName(rr.Header().Name)
		s.records[n] = append(s.records[n], rr)
	}
	if err := zp.Err(); err != nil {
		t.Fatalf("dnstest: parse zone: %v", err)
	}

	var pc net.PacketConn
	var l net.Listener
	var err error
	// UDP and TCP must share one port. On Windows large port ranges can be
	// reserved for one protocol only, and the OS hands out ephemeral ports
	// sequentially, so after a few failures random ports outside the
	// ephemeral range are tried as well.
	for i := 0; i < 200; i++ {
		addr := "127.0.0.1:0"
		if i%2 == 1 {
			addr = fmt.Sprintf("127.0.0.1:%d", 20000+rand.Intn(20000))
		}
		l, err = net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		pc, err = net.ListenPacket("udp", l.Addr().String())
		if err == nil {
			break
		}
		_ = l.Close()
	}
	if err != nil {
		t.Fatalf("dnstest: no port free for both UDP and TCP: %v", err)
	}
	s.Addr = l.Addr().String()

	started := make(chan struct{}, 2)
	notify := func() { started <- struct{}{} }
	s.udp = &dns.Server{PacketConn: pc, Handler: s, NotifyStartedFunc: notify}
	s.tcp = &dns.Server{Listener: l, Handler: s, NotifyStartedFunc: notify}
	go func() { _ = s.udp.ActivateAndServe() }()
	go func() { _ = s.tcp.ActivateAndServe() }()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("dnstest: server did not start")
		}
	}
	t.Cleanup(func() {
		_ = s.udp.Shutdown()
		_ = s.tcp.Shutdown()
	})
	return s
}

// Add inserts records into the served data.
func (s *Server) Add(rrs ...dns.RR) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rr := range rrs {
		n := dns.CanonicalName(rr.Header().Name)
		s.records[n] = append(s.records[n], rr)
	}
}

// Queries returns how many queries the server has received.
func (s *Server) Queries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queries
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries++
	m := new(dns.Msg)
	m.SetReply(req)
	if s.opts.Refuse || len(req.Question) != 1 {
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	name := dns.CanonicalName(q.Name)
	if !s.opts.Recursive && !dns.IsSubDomain(s.apex, name) {
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}
	m.Authoritative = !s.opts.NoAA && !s.opts.Recursive
	m.RecursionAvailable = s.opts.Recursive
	if opt := req.IsEdns0(); opt != nil {
		m.SetEdns0(opt.UDPSize(), opt.Do())
	}

	// Delegations below the apex produce a referral.
	if cut := s.zoneCut(name); cut != "" && q.Qtype != dns.TypeDS {
		m.Authoritative = false
		for _, rr := range s.records[cut] {
			if rr.Header().Rrtype == dns.TypeNS {
				m.Ns = append(m.Ns, rr)
			}
		}
		_ = w.WriteMsg(m)
		return
	}

	rrs, exists := s.records[name]
	if !exists && !s.hasDescendant(name) {
		m.Rcode = dns.RcodeNameError
		m.Ns = s.soa()
		_ = w.WriteMsg(m)
		return
	}
	for _, rr := range rrs {
		t := rr.Header().Rrtype
		if t == q.Qtype || (t == dns.TypeCNAME && q.Qtype != dns.TypeCNAME) ||
			(t == dns.TypeRRSIG && rr.(*dns.RRSIG).TypeCovered == q.Qtype) {
			m.Answer = append(m.Answer, rr)
		}
	}
	if len(m.Answer) == 0 {
		m.Ns = s.soa()
	}
	if n := s.opts.TruncateUDP; n > 0 && len(m.Answer) > n && w.LocalAddr().Network() == "udp" {
		m.Answer = nil
		m.Truncated = true
	}
	_ = w.WriteMsg(m)
}

func (s *Server) soa() []dns.RR {
	for _, rr := range s.records[s.apex] {
		if rr.Header().Rrtype == dns.TypeSOA {
			return []dns.RR{rr}
		}
	}
	return nil
}

// zoneCut returns the delegation point at or above name (below the apex), if any.
func (s *Server) zoneCut(name string) string {
	labels := dns.SplitDomainName(name)
	for i := len(labels) - 1; i >= 0; i-- {
		n := dns.Fqdn(strings.Join(labels[i:], "."))
		if n == s.apex || !dns.IsSubDomain(s.apex, n) {
			continue
		}
		for _, rr := range s.records[n] {
			if rr.Header().Rrtype == dns.TypeNS {
				return n
			}
		}
	}
	return ""
}

func (s *Server) hasDescendant(name string) bool {
	for n := range s.records {
		if n != name && dns.IsSubDomain(name, n) {
			return true
		}
	}
	return false
}
