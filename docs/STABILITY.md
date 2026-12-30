# Stability and deprecation

This page says what Klyvren promises about its interfaces and how something is retired. The promises start with 1.0.0. The public API and the file format are frozen from 0.1.0-rc.1 (section 5); before that every pre-release could change anything. Each change is in [CHANGELOG.md](../CHANGELOG.md). What counts as a stable file format is in [COMPATIBILITY.md](COMPATIBILITY.md).

## 1. What is covered from 1.0.0

| Interface | What is stable |
|---|---|
| Rust crate `klyvren` (the one applications depend on), and the crates `klyvren-core` and `klyvren-format` behind it | Everything exported from the crate roots and documented. The modules inside `klyvren-core` are private; only its root exports are public. |
| Python package `klyvren` | The names in `klyvren.__all__`, their arguments and their results. |
| Command line `klyvren` | The command names, option names, defaults, exit codes (see [API.md](API.md)) and the text written to standard output. |
| File and blob formats | Everything in [FORMAT.md](FORMAT.md). |
| Published test vectors | Never changed or removed. |

Not covered:

- The text of error messages written to standard error, apart from the first word `klyvren:`.
- The layout of items inside the crates that are not exported from the root, and anything marked `#[doc(hidden)]`.
- The `fuzz/` project, the scripts in `scripts/` and `tools/`, the benchmarks and the continuous-integration workflows.

## 2. Version numbers

Klyvren follows [Semantic Versioning](https://semver.org/).

- A **patch** release (1.0.1) fixes defects and changes no interface.
- A **minor** release (1.1.0) may add functions, options, commands, error kinds, struct fields behind builder methods and format versions that old versions can ignore. Everything that worked still works.
- A **major** release (2.0.0) may remove or change an interface that was deprecated, as in section 3. It still opens blobs from the 1.x series.
- The minimum supported Rust version may rise in a minor release. The change is listed in the changelog, and the new minimum is a release that is at least six months old.
- The crates and the Python package are released together with the same version number.

Settings and error types are built so that a minor release can extend them: `Error`, `PassphraseCost`, `OpenPolicy`, `SelfTestReport` and `SelfTestFailure` are `#[non_exhaustive]`, and settings are built with `new()` and `with_` methods.

## 3. How something is retired

1. **Announce.** The change is written in the changelog under "Deprecated", with what to use instead.
2. **Warn.** In the same release the Rust item gets `#[deprecated]` with a note, the Python function raises a `DeprecationWarning`, and the command line prints a line starting with `klyvren: deprecated:` to standard error. The deprecated item keeps working exactly as before.
3. **Wait.** The item stays for at least one full minor release and at least six months, whichever is longer.
4. **Remove.** The item is removed in the next major release, and the changelog says so.

A security defect is the exception. If an interface cannot be made safe, it may be removed or changed in a minor or patch release, with a security advisory and a changelog entry that name the replacement.

## 4. What never changes

A release never turns a failing check into a passing one in a way that weakens a claim in [THREAT_MODEL.md](THREAT_MODEL.md). Limits can be loosened only if the threat model still holds; they are tightened only by a security fix.

## 5. The freeze from 0.1.0-rc.1

From the first release candidate until 1.0.0:

- The public API (section 1), the command line, the file and blob formats and the published test vectors do not change. The `semver` check compares every pull request with the newest published version and must pass.
- Allowed: fixes for defects, documentation, tests, and changes that touch no interface. A fix for a security defect may change an interface only as section 3 allows, with an advisory and a changelog entry.
- A change to an interface needs a new release candidate, and the release notes say what changed and why.
- Pre-release versions are published for people to test; nothing in a release candidate is promised to be final until 1.0.0 is released.
