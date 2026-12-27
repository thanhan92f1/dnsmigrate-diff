# Contributing

Thanks for your interest in improving dnsmigrate-diff.

## Reporting problems

Open an issue with the command line you ran, the output (`--format json` is
most useful) and what you expected instead. Replace real zone names and
addresses with documentation values (`example.com`, `192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) if you prefer not to
share them.

## Development

You need Go 1.22 or newer.

```sh
go vet ./...
go test -race ./...
golangci-lint run
```

The tests start small authoritative DNS servers in-process on `127.0.0.1`
(package `internal/dnstest`), so they need no network access. When adding a
check, add a test that serves two slightly different zones and asserts the
finding, plus a table test for any new normalisation rule in
`internal/normalize`.

Layout:

| Package | Purpose |
|---|---|
| `cmd/dnsmigrate-diff` | command line, flag parsing, name sources |
| `internal/probe` | server resolution, queries, UDP to TCP fallback, rate limit |
| `internal/normalize` | canonical RDATA and RRset comparison |
| `internal/names` | zone file, AXFR, names list and built-in labels |
| `internal/compare` | the comparison and all findings |
| `internal/report` | text, JSON and Markdown output |

## Pull requests

* Keep changes focused; one topic per pull request.
* Run `gofmt`, the tests and the linter before pushing; CI runs them on Linux and Windows.
* Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
* By contributing you agree that your contribution is licensed under the Apache License 2.0.
