# Rules for AI coding agents

Klyvren is security software. These rules apply to every AI coding agent (any tool or model) and to the person using it. The person is responsible for every line that is submitted. How a person may use AI, and what to disclose, is in [AI_USAGE.md](AI_USAGE.md).

## Before changing anything

1. Read [docs/DEVELOPMENT.md](../docs/DEVELOPMENT.md), [docs/FORMAT.md](../docs/FORMAT.md), [docs/THREAT_MODEL.md](../docs/THREAT_MODEL.md) and [docs/STABILITY.md](../docs/STABILITY.md).
2. Work on a branch. Never commit to `main`.
3. Open or find an issue first for anything that changes behaviour, the public API or the file format.

## What an agent must not do

- Do not push, merge, tag, publish, change repository settings, or create releases. A person does these.
- Do not change the file format, the algorithms or the published test vectors to make a test pass. A failing vector means the code is wrong, or the specification and the checker in `tools/` must change together, in a change that explains why.
- Do not add a dependency without a reason written in the pull request. `cargo deny check` and `cargo audit` must pass.
- Do not weaken a lint, a check, a required workflow or a pinned version.
- Do not write real keys, passphrases, tokens or personal data into code, tests, logs, commit messages or prompts. Use fixed test values.
- Do not invent facts. If the code, the specification and the documents disagree, report it; do not pick one silently.
- Do not paste code from a source with an incompatible licence. The project is MIT OR Apache-2.0.

## Code rules

- Full words in every name, comment, commit message and document. No short forms, no single-letter names.
- Constants go in `constants.rs`. Every public item has a documentation comment.
- Library code does not use `unwrap`, `expect`, `panic!`, indexing or unchecked arithmetic (Clippy denies them).
- Secret data goes in types that wipe on drop. Failures that depend on a secret return the one error that gives no reason.
- Public argument order is data first, context last, in Rust, Python and the command line.
- A change that touches cryptography, the parser, the format or the Argon2 limits needs a test that fails without the change, and an update to the threat model row it affects.
- Documents read direct and impersonal. No open questions to the author inside a document.

## Checks before a pull request

Run `scripts/check.sh` and fix every failure. It runs formatting, Clippy, tests, documentation, the minimum Rust version, `cargo deny`, `cargo audit`, packaging, the test vectors, the Python tests, the interoperability check and the examples. Paste the result summary in the pull request.

## Commits and pull requests

- Few, larger commits, each one explained in its message. Commits are signed by the author.
- The pull request states what changed and why, how it was checked, and the AI use (see [AI_USAGE.md](AI_USAGE.md)).
- A person reads and understands every changed line before asking for review. Output that was not read is not submitted.
- Do not add automatic attribution lines to commits or pull request text unless the project owner asks for them.
