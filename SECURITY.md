# Security policy

Klyvren is **experimental and not audited**. Until an independent audit is published and a 1.0 release exists, do not use it to protect real secrets. Reports are still welcome and taken seriously.

## Reporting a vulnerability

**Do not open a public issue.** Report privately:

1. Go to the repository's **Security** tab and choose **Report a vulnerability** (GitHub private vulnerability reporting):
   <https://github.com/UTSAVS26/Klyvren/security/advisories/new>
2. Include what you found, how to reproduce it, the version or commit, and the impact you expect.

> A dedicated security email address will be added here once the project domain exists. Until then, use the private reporting link above.

## What happens next

This is a one-person project with outside reviewers, so the targets below are honest rather than ambitious.

| Severity | Examples | Acknowledge within | Fix target |
|---|---|---|---|
| Critical | key or plaintext recovery, authentication bypass | 2 days | 7 days |
| High | nonce reuse path, secret left in memory or logs, timing leak of a key | 2 days | 30 days |
| Medium | panic on malformed input, weaker-than-documented guarantee | 5 days | 90 days |
| Low | hardening, documentation errors with security impact | 10 days | next release |

Disclosure is coordinated: we agree a date with you, fix first, then publish an advisory that credits you unless you prefer not to be named.

## Scope

In scope: code in this repository, the file and wire formats, the specifications in `docs/`, the release and CI configuration.

Out of scope: bugs in third-party dependencies (report them upstream, tell us too), attacks that need a compromised machine or a malicious operating system, social engineering, and denial of service by sending very large inputs to a function documented as unbounded.

## Bounty

There is no bug bounty yet, because there is no funding. We will credit you, and say so plainly if that changes.

## Supported versions

Only the latest commit on `main` is supported while the project is pre-1.0.
