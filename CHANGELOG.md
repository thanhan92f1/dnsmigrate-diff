# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- Live comparison of two or more groups of authoritative nameservers
  (`--old`/`--new` or repeatable `--group NAME=ns,...`), the first group being the baseline.
- Direct, non-recursive queries over UDP with EDNS0 and TCP fallback on
  truncation or UDP failure; per-server rate limit and global concurrency limit.
- Name sources: zone apex, RFC 1035 zone file, AXFR, names list or file, and a
  built-in list of common labels plus DKIM selectors.
- Semantic RRset comparison: order-, case- and TTL-insensitive, TXT
  character-string concatenation, canonical IPv6, duplicate collapsing.
- Findings: missing, extra and different records, CNAME versus data
  conflicts, CNAME next to other data, servers within a group disagreeing,
  NXDOMAIN versus NODATA, TTL differences, SOA serial drift, SOA minimum
  differences, lame servers, groups with no usable server, apex NS set not
  matching the intended delegation.
- DNSSEC checks against the parent DS RRset (looked up through a recursive
  resolver): unsigned zone while a DS exists, no DNSKEY matching any DS,
  partially signed groups, signing lost at the new provider.
- Text, JSON and Markdown reports; exit status 0 (equivalent), 1 (differences), 2 (error).
- Release binaries for Linux (amd64, arm64), macOS (amd64, arm64) and Windows (amd64) with SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/dnsmigrate-diff/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/dnsmigrate-diff/releases/tag/v0.1.0
