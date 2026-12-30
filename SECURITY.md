# Security policy

Klyvren is **experimental and not audited**. Until an independent audit is published and a 1.0 release exists, do not use it to protect real secrets. Reports are still welcome and taken seriously.

## Reporting a vulnerability

**Do not open a public issue or a public discussion.** Report privately:

1. Go to the repository's **Security** tab and choose **Report a vulnerability** (GitHub private vulnerability reporting):
   <https://github.com/UTSAVS26/Klyvren/security/advisories/new>
2. Include what you found, how to reproduce it, the version or commit, and the impact you expect.

> A dedicated security email address will be added here once the project domain exists. Until then, use the private reporting link above.

Supply-chain problems (a tampered release file, a wrong attestation, a compromised workflow or dependency) are reported the same private way. To check a release yourself, follow [docs/VERIFY.md](docs/VERIFY.md).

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

The same policy is in the README, under "Which versions are supported".

While the project is pre-1.0, two things are supported: the latest published pre-release, and the `main` branch. Fixes land on `main` first and are released as a new pre-release.

Yanked versions and older pre-releases get no fixes. A yanked version is withdrawn because it has a known problem; moving to the latest pre-release is the remedy.

## Disclosure timeline

Disclosure is coordinated. The steps and the limits on time are:

1. **Report.** A private report is acknowledged within the time in the table above.
2. **Assessment.** The report is confirmed or answered, with a severity, within the same acknowledgement time or soon after.
3. **Fix.** The fix target is the number of days in the table for the severity.
4. **Release and advisory.** A fixed version is released, and an advisory is published that credits the reporter unless the reporter prefers not to be named.
5. **Maximum time to publication.** The report becomes public no later than 90 days after it was received, whether or not a fix has been released. If a fixed version is released earlier, the advisory is published at that time, or on a date agreed with the reporter.
6. **Exception.** If a fix needs more than 90 days, the maintainer and the reporter agree a new date in writing before the 90 days end. Without an agreement, the 90-day date stands.

A report that is already public, or is being actively exploited, is handled on a shorter schedule.
