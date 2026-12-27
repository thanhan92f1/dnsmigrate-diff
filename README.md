# dnsmigrate-diff

[![CI](https://github.com/thanhan92f1/dnsmigrate-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/dnsmigrate-diff/actions/workflows/ci.yml)

A safety check for DNS provider migrations and multi-provider setups.

Before you point a zone's NS delegation at a new provider, `dnsmigrate-diff`
asks the old and the new authoritative nameservers the same questions,
directly and non-recursively, and tells you where their answers differ. It
compares what the servers **actually serve**, not what an export file or a
control panel claims.

```console
$ dnsmigrate-diff --zone example.com \
    --old ns1.old.example,ns2.old.example \
    --new a.new.example,b.new.example
Zone example.com.: DIFFERENT: 1 critical, 3 difference(s), 1 warning(s)
Checked 38 names with 1412 queries. Parent DS: present: 31589 alg 13 digest 2

Group old (baseline): DNSSEC signed: 31589 alg 13 KSK, matches parent DS; 4711 alg 13 ZSK
  apex NS: ns1.old.example. ns2.old.example.
  ns1.old.example (192.0.2.1:53)  serial 2026122801
  ns2.old.example (192.0.2.2:53)  serial 2026122801
Group new: DNSSEC unsigned
  apex NS: a.new.example. b.new.example.
  a.new.example (198.51.100.1:53)  serial 7
  b.new.example (198.51.100.2:53)  serial 7

Findings:

CRITICAL   dnssec             example.com. DS [new]
           the parent zone publishes DS records but this group serves the zone unsigned: ...

DIFFERENCE different          api.example.com. A [new]
           records differ: 1 only at baseline, 1 only here
             - A 192.0.2.30
               A 192.0.2.31
             + A 192.0.2.32

DIFFERENCE missing            legacy.example.com. A [new]
           served by the baseline but missing here
             + (NXDOMAIN)
             - A 192.0.2.99

DIFFERENCE cname-conflict     shop.example.com. A [new]
           baseline answers with A data, this group with a CNAME
             - A 192.0.2.40
             + CNAME shops.example.net.

WARNING    ttl                mail.example.com. A [new]
           same records, TTL differs: 3600 at baseline, 300 here
```

## Why

Moving a zone between DNS providers usually means exporting records from one
control panel and importing them into another. Things go wrong quietly:

* records that the import silently dropped (long TXT, `CAA`, `TLSA`, `SRV`, names next to wildcards);
* provider-specific "alias" or "flattened CNAME" records that become something else;
* a DKIM key split into several TXT strings that got re-joined with a stray space;
* the new provider signing the zone with its own keys while the registrar still publishes the old DS
  (validating resolvers return SERVFAIL for the whole zone the moment the delegation changes);
* one of the new provider's servers not serving the zone at all (a lame server);
* the new provider's apex NS RRset not matching the delegation you are about to configure.

`dnsmigrate-diff` finds those before your users do. It is equally useful for
**multi-provider** setups (two providers serving the same zone at once), where
the providers must stay in sync all the time.

## What it checks

For every name, it queries every record type at every server of every group:

| Check | Severity |
|---|---|
| Record present at the baseline, missing at the compared group (`missing`) | difference |
| Record present at the compared group only (`extra`) | difference |
| Same name and type, different values (`different`) | difference |
| CNAME on one side, other data on the other (flattening), or CNAME next to other data (`cname-conflict`) | difference |
| Servers in the same group give different answers (`group-inconsistent`) | difference |
| A query failed on one server (`query-error`) | difference |
| Server is lame: REFUSED, SERVFAIL, timeout, no AA bit, no SOA (`lame`) | critical (warning in the baseline group) |
| No server of a compared group serves the zone (`no-usable-servers`) | critical |
| Apex NS RRset differs from the intended delegation (`ns-mismatch`) | difference |
| Parent has DS but the group serves the zone unsigned, or no served DNSKEY matches any parent DS (`dnssec`) | critical |
| Only some servers of a group serve DNSKEY (`dnssec`) | critical with DS, otherwise difference |
| Zone signed at the old provider, unsigned at the new one, no DS at the parent (`dnssec`) | warning |
| Same records, different TTL (`ttl`) | warning |
| NXDOMAIN on one side, NODATA on the other (`nxdomain-vs-nodata`) | warning |
| SOA serials differ between servers of one group (`soa-serial-drift`) | warning |
| SOA minimum (negative caching TTL) differs between groups (`soa-minimum`) | warning |

RRsets are compared **semantically**: record order, owner and RDATA domain
name case, TTL (reported separately), IPv6 notation, duplicate records and the
splitting of TXT records into character strings (`"v=spf1 " "-all"` equals
`"v=spf1 -all"`) do not matter. SOA serials, SOA MNAME/RNAME and the apex NS set
naturally differ between providers and are not reported as record differences.

Queries go out over UDP with EDNS0 (1232 bytes) and fall back to TCP when an
answer is truncated or UDP fails. The recursion-desired bit is cleared. A
per-server rate limit (`--rate`, default 20 queries per second per address)
and a global concurrency limit (`--concurrency`) keep the tool polite.

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/thanhan92f1/dnsmigrate-diff/releases) and
check it against `SHA256SUMS`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Or build from source with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/dnsmigrate-diff/cmd/dnsmigrate-diff@latest
```

The binary is static (`CGO_ENABLED=0`) and has no runtime dependencies.

## Usage

```
dnsmigrate-diff --zone ZONE --old NS[,NS...] --new NS[,NS...] [options]
```

Nameservers can be host names (resolved with the system resolver, IPv4 by
default, see `--ip-family`), IP addresses, `host:port`, or `[IPv6]:port`.
A host name with several addresses is queried at each address.

### Where the names come from

The tool can only compare names it knows about. It combines:

1. the zone apex (always);
2. `--zone-file FILE`: every owner name and record type in an RFC 1035 master
   file (an export from the old provider, a BIND zone file);
3. `--axfr`: a zone transfer from the baseline servers, if they allow it;
4. `--names www,api,_sip._tls` and `--names-file FILE`: your own list
   (relative labels, `@` for the apex, or absolute names);
5. a built-in list of common labels (`www`, `mail`, `autodiscover`, `_dmarc`,
   `_mta-sts`, `_smtp._tls`, SRV labels for mail, calendar, SIP and XMPP, ...)
   plus `<selector>._domainkey` for the DKIM selectors given by
   `--dkim-selectors` (default `default,dkim,google,k1,mail,s1,s2,selector1,selector2`).
   Disable with `--no-common`.

Every name is queried for `A`, `AAAA`, `CNAME`, `MX`, `TXT` and `CAA`; names
whose first label starts with `_` also get `SRV` and `TLSA`; types found in
the zone file or AXFR (for example `PTR`, `NAPTR`, `HTTPS`, `SSHFP`) are added.
`--types` replaces the default list. The apex SOA, NS and DNSKEY RRsets are
always checked separately.

### Examples

Compare the current provider with the new one, using an export of the zone:

```sh
dnsmigrate-diff --zone example.com \
  --old ns1.old.example,ns2.old.example \
  --new a.new.example,b.new.example \
  --zone-file example.com.zone
```

Write a Markdown report for the change ticket and fail a CI job on differences:

```sh
dnsmigrate-diff --zone example.com --old ns1.old.example --new a.new.example \
  --names-file names.txt --format markdown --output migration-report.md
```

Machine-readable output:

```sh
dnsmigrate-diff --zone example.com --old 192.0.2.1 --new 198.51.100.1 --format json \
  | jq '.findings[] | select(.severity == "critical")'
```

Multi-provider setup where both providers must publish the combined NS set:

```sh
dnsmigrate-diff --zone example.com \
  --group primary=ns1.provider-a.example,ns2.provider-a.example \
  --group secondary=ns1.provider-b.example,ns2.provider-b.example \
  --expect-ns ns1.provider-a.example,ns2.provider-a.example,ns1.provider-b.example,ns2.provider-b.example
```

Check the IPv6 addresses of the nameservers too, with a slower query rate:

```sh
dnsmigrate-diff --zone example.com --old ns1.old.example --new a.new.example --ip-family both --rate 5
```

### Groups and the baseline

`--old` is the baseline group and `--new` the compared group. With `--group
NAME=ns1,ns2` (repeatable) you can name groups yourself or compare more than
two; the first group given (`--old`, else the first `--group`) is the baseline
and every other group is compared against it.

The intended apex NS set of a group defaults to the host names you gave for it
(IP literals are skipped). `--expect-ns` overrides it for all compared groups.

### Parent DS

To judge whether a DNSSEC difference would break resolution, the tool looks up
the zone's DS RRset through a recursive resolver: `--resolver`, or the first
`nameserver` in `/etc/resolv.conf`. If that is not possible (for example on
Windows without `--resolver`), DNSSEC findings are reported as warnings with
the advice to check the registrar. `--skip-parent-ds` disables the lookup.

### Options

| Option | Default | Meaning |
|---|---|---|
| `--zone` | (required) | zone to compare |
| `--old`, `--new` | | baseline and compared nameservers |
| `--group NAME=ns,...` | | additional or alternative groups (repeatable) |
| `--zone-file` | | read names and types from a zone file |
| `--axfr` | off | read names and types by AXFR from the baseline |
| `--names`, `--names-file` | | extra names or labels |
| `--no-common` | off | skip the built-in label list |
| `--dkim-selectors` | see above | DKIM selectors to check |
| `--types` | | record types to query instead of the defaults |
| `--expect-ns` | group host names | apex NS set the compared groups must publish |
| `--resolver` | resolv.conf | recursive resolver for the parent DS lookup |
| `--skip-parent-ds` | off | do not look up the parent DS |
| `--ip-family` | `4` | `4`, `6` or `both` for nameserver host names |
| `--timeout` | `3s` | timeout per query |
| `--retries` | `1` | extra UDP attempts before the TCP fallback |
| `--concurrency` | `16` | queries in flight |
| `--rate` | `20` | queries per second per server address (`0` = unlimited) |
| `--format` | `text` | `text`, `json` or `markdown` |
| `--output` | stdout | write the report to a file |
| `--ignore-ttl` | off | do not report TTL differences |
| `--strict` | off | warnings also make the exit status 1 |

### Exit status

| Code | Meaning |
|---|---|
| 0 | equivalent (warnings allowed unless `--strict`) |
| 1 | differences or critical problems found |
| 2 | error: bad arguments, unresolvable nameserver, no usable baseline server |

## Migration checklist

1. **Lower TTLs first.** A day or two before the switch, lower the TTL of the
   records you expect to change and, at the registrar, of the NS delegation if
   possible. Run the tool once to record the current TTLs (`ttl` warnings show
   where the providers differ).
2. **Import the zone at the new provider** and re-run until there are no
   `missing`, `extra`, `different` or `cname-conflict` findings you cannot explain.
   Pay special attention to apex "alias" records, long TXT records (DKIM),
   `CAA`, `TLSA` and `SRV`.
3. **Fix the apex NS set** at the new provider so that it matches the delegation
   you will configure (`ns-mismatch`).
4. **Sort out DNSSEC before touching the delegation.** If the parent has a DS,
   either remove the DS and wait for its TTL plus the parent's negative TTL, or
   use a multi-signer setup (the new provider's DNSKEY published at the old
   provider and vice versa, DS for both KSKs at the parent). Zero `dnssec`
   critical findings is a hard requirement.
5. **Make sure every new server answers** (no `lame`, no `group-inconsistent`,
   no `soa-serial-drift` that does not settle).
6. **Freeze changes** at the old provider, run the tool one last time, and keep
   the report (`--format markdown`) with the change record.
7. **Change the delegation** at the registrar. Keep the old provider serving
   the zone, unchanged, for at least the old NS TTL plus the parent's NS TTL
   (often two days), because resolvers keep using cached delegations.
8. **Keep comparing** until the old provider is switched off, then restore
   normal TTLs.

## Limitations

* **Only names it knows about.** Without a zone file or AXFR, names that are
  neither in your list nor in the built-in list are not compared. DNS offers no
  other way to enumerate a zone.
* **Geo-, latency- and weighted answers.** Providers that answer differently
  depending on the client's location, EDNS Client Subnet or random weighting
  will show up as `different` or `group-inconsistent`. Run the tool from the
  vantage points that matter, or leave those names out.
* **ANAME / ALIAS / CNAME flattening.** Apex aliases are synthesised by each
  provider from the target's current addresses; the old and new provider may
  resolve them at different times or from different locations, so address
  differences there are expected. A flattened alias on one side and a CNAME
  on the other is reported as `cname-conflict`.
* **Wildcards.** A wildcard is only compared through the names you query.
  If `*.example.com` is in the zone file it is queried literally, which
  matches the wildcard record itself, but the coverage of a wildcard (which
  names it synthesises answers for, and which existing names block it) is not
  analysed. A name that one provider synthesises from a wildcard and the other
  does not shows up as `missing` or `extra`.
* **DNSSEC is checked, not validated.** The tool checks whether DNSKEY RRsets
  exist and match the parent DS; it does not validate signatures, NSEC/NSEC3
  chains or signature lifetimes. Use [dnssec-lint](https://github.com/thanhan92f1/dnssec-lint) for that.
* **Negative answers** are compared by type (NXDOMAIN versus NODATA), not by
  the SOA or NSEC records in the authority section.
* **Rate limits on the provider side.** Large zones produce many queries
  (names × types × servers). Lower `--rate` if a provider starts refusing
  queries; refusals appear as `query-error` findings.

## Related tools

* [zonelint](https://github.com/thanhan92f1/zonelint): an offline linter for zone files. Use it on the
  export before importing it at the new provider.
* [dnssec-lint](https://github.com/thanhan92f1/dnssec-lint): a DNSSEC health checker (DS/DNSKEY chain,
  RRSIG validity, algorithm policy, NSEC3 parameters).

`dnsmigrate-diff` is different from both: it does not lint files and does not
validate signatures; it compares what two live sets of authoritative servers
serve, right now.

## Licence

Apache License 2.0, see [LICENSE](LICENSE).
