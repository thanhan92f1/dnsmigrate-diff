# Security policy

## Supported versions

Security fixes are made for the latest released version.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/dnsmigrate-diff/security/advisories/new)
instead. You can expect an acknowledgement within a week.

## Scope notes

dnsmigrate-diff sends ordinary DNS queries to the servers you name and parses
the answers. Answers come from servers that may be outside your control, so
problems such as crashes or excessive resource use triggered by crafted DNS
responses are in scope. The tool never writes to a server and only performs a
zone transfer when `--axfr` is given.
