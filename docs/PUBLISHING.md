# Publishing a release

For the maintainer. Nothing here needs a token to be stored in the repository or given to anyone else.

## Before the first public release

Done for 0.1.0-alpha.1:

- [x] The early commit history had a personal email address, so the public repository was started from a single clean commit.
- [x] Two-factor authentication is on for GitHub, crates.io and PyPI.
- [x] Trademark search for the name "Klyvren" (software, classes 9 and 42) is done.
- [x] The repository is public, branch protection is on, and private vulnerability reporting and secret scanning are enabled.
- [x] GitHub Discussions is on with the categories Announcements, Q&A, Ideas and Show and tell, for questions that are not bugs.

Still open:

- [ ] Outside reviewers have been invited to read `docs/FORMAT.md` and `docs/THREAT_MODEL.md` (see section 6 of the threat model).
- [ ] Every release: `scripts/check.sh` passes, and so do the CI jobs `python`, `vectors` and `package`.
- [ ] Every release: read the result of the latest scheduled fuzz run, or start one (`gh workflow run fuzz.yml -f duration_seconds=3000`), before tagging.
- [ ] Every release: the GitHub milestone with the same title as the version (for example `0.1.0-alpha.3`) exists, and every issue in it is closed or moved to a later milestone. The release workflow checks this first and stops if it is not so (`scripts/check_milestone.sh VERSION` runs the same check).
- [ ] Every release: `CHANGELOG.md` has a `## [VERSION]` section (the `[Unreleased]` heading renamed) before the tag is created. The release workflow and `scripts/release_notes.sh` fail without it.
- [ ] Every release: read the open results of the scan workflows (see "Scans" below) and the code scanning alerts in the Security tab.

## Rust (crates.io)

The `Release` workflow publishes the crates with crates.io trusted publishing (no token is stored). The upload only starts after a repository admin approves the `crates-io` environment.

One-time setup:
1. On crates.io, open each of the four crates (`klyvren-format`, `klyvren-core`, `klyvren`, `klyvren-cli`), go to Settings, Trusted Publishing, and add a GitHub publisher: owner `UTSAVS26`, repository `Klyvren`, workflow `release.yml`, environment `crates-io`.
2. In the GitHub repository settings create an environment named `crates-io` and add the repository admin as a required reviewer. The `publish-crates` job then waits until that admin approves it.

The job first runs `cargo package --workspace --locked`, which builds every crate from its packaged files while no token exists, so no build script of a dependency runs with the token. Then it mints the token and runs `cargo publish --workspace --locked --no-verify`, which publishes in dependency order without building again. The Python crate is not published to crates.io. A published version can be yanked but never deleted, so run the rehearsal first:
```
cargo publish --workspace --dry-run --locked    # publishes nothing
```

Manual fallback (if trusted publishing is not set up): create a token at <https://crates.io/settings/tokens> limited to "publish-new" and "publish-update", run `cargo login`, then `cargo publish --workspace --locked` from a clean checkout of the tagged commit, and revoke the token afterwards.

## Python (PyPI)

Wheels are built by the `Release` workflow when a tag is pushed, and uploaded with PyPI trusted publishing (no password or token is stored). The upload starts only after the crates are on crates.io, and it skips files PyPI already has, so it is safe to approve again after a failure.

One-time setup:
1. On <https://pypi.org/manage/account/publishing/> add a **pending publisher**: project `klyvren`, owner `UTSAVS26`, repository `Klyvren`, workflow `release.yml`, environment `pypi`.
2. In the GitHub repository settings create an environment named `pypi` and add the repository admin as a required reviewer, so every upload needs admin approval.

## Cut the release

First, a pull request renames the `[Unreleased]` heading of `CHANGELOG.md` to `[VERSION] - DATE` and is merged. Then tag the merged commit:

```
git switch main && git pull --ff-only
git tag -s v0.1.0-alpha.2 -m "Klyvren 0.1.0-alpha.2"   # signed tag
git push origin v0.1.0-alpha.2
```
The `Release` workflow then does this, in order:

1. **Gate.** The tag must be a signed annotated tag that GitHub verifies, on `main`, with passing CI. `scripts/check_release_version.py` checks that the tag matches the version in `Cargo.toml`, `pyproject.toml` and `klyvren/__init__.py`, that `fuzz/Cargo.lock` records the same version for `klyvren-core` and `klyvren-format`, and that `CHANGELOG.md` has a `## [VERSION]` section. The GitHub milestone titled like the version must have at least one closed issue and no open issue.
2. **Build.** Wheels (Linux, macOS, Windows), a source distribution, the `klyvren` program and a software bill of materials for each crate. Each wheel and program is run once before it is attested, and every file gets a build attestation.
3. **crates.io.** Waits for an admin to approve the `crates-io` environment, then publishes the crates.
4. **PyPI.** Starts only after step 3 worked, waits for an admin to approve the `pypi` environment, then uploads.
5. **Draft release.** Makes a draft GitHub release for the tag with the programs (`klyvren-linux-x86_64`, `klyvren-macos-arm64`, `klyvren-windows-x86_64.exe`), the wheels, the source distribution, the software bills of materials, `SHA256SUMS` (with its own attestation) and the release notes. The notes are the matching section of `CHANGELOG.md`, the issues closed in the milestone, and how to check the files (`scripts/release_notes.sh VERSION` writes them).

If a step fails, fix the cause and re-run the failed jobs from the Actions page. The PyPI upload can be run again safely. The draft release job can be run again while the release is still a draft: it replaces the files and notes of the draft. It fails if a published release for the tag exists, and never changes it.

The crates.io upload cannot publish the same version twice. If it published only some crates, `publish-pypi` and `draft-release` do not start, and re-running `publish-crates` fails on the crates that exist. Two ways forward:
- Recommended: yank the published crates (`cargo yank --version VERSION CRATE`), fix the cause, and release the next version with a new tag.
- Manual: publish the missing crates by hand from a clean checkout of the tagged commit, in dependency order (`cargo publish --locked -p klyvren-format`, then `klyvren-core`, `klyvren`, `klyvren-cli`, skipping those already published), then download the wheels and source archive of the run (`gh run download RUN_NUMBER --pattern 'wheels-*' --pattern sdist`) and upload them with `twine` using a short-lived PyPI token limited to the project, revoked afterwards. The workflow cannot finish this release on its own, because its later jobs require `publish-crates` to have succeeded; the draft release must then be made by hand, so prefer the yank path.

Finally: open the draft release on the Releases page, read it, and publish it.

## After publishing

- Run `scripts/verify_release.sh VERSION` (for example `scripts/verify_release.sh 0.1.0-alpha.3`). It installs the release from crates.io and PyPI in clean temporary folders, runs `self-test` on both, compares the vectors hash with the file inside the published crate, checks the build attestation of every file of the GitHub release (made by `release.yml` from the tag of the version), that `SHA256SUMS` lists exactly the other files, that the PyPI files are the attested files, and that every software bill of materials is a CycloneDX file, and runs the program for your system. It needs `gh` signed in. It must print `Release VERSION verified.` Run it again on another system to check that system's program.
- Check the three install commands from the README on a clean machine: `cargo add klyvren`, `pip install klyvren`, and `cargo install klyvren-cli`. While the only published version is a pre-release, plain `pip install klyvren` installs it; once a stable version exists, pre-releases need `pip install --pre klyvren`.
- Run `klyvren self-test` and `python tools/verify_vectors.py` against the published versions.

## Scans

These workflows run on their own. None of them is a required check yet; a workflow becomes required only after a clean run has been read and the findings are triaged (real findings fixed, false positives dismissed with a written reason).

| Workflow | When | What it does |
|---|---|---|
| `codeql.yml` | pull requests, `main`, weekly | CodeQL for Rust, Python and GitHub Actions; alerts are under Security, Code scanning |
| `dependency-review.yml` | pull requests | blocks a pull request that adds a dependency with a known vulnerability (moderate or worse) or a licence outside the list in `deny.toml` |
| `scorecard.yml` | `main`, weekly | OpenSSF Scorecard; result at scorecard.dev and in the README badge |
| `workflow-lint.yml` | changes under `.github/` | `actionlint` and `zizmor` on the workflow files |
| `semver.yml` | pull requests, `main` | `cargo-semver-checks` against the newest version on crates.io; a required check from the API freeze (0.1.0-rc.1) |
| `coverage.yml` | pull requests, `main` | coverage report in the job summary and as an artifact |
| `mutants.yml` | weekly, on demand | mutation testing of `klyvren-format` and `klyvren-core`; the missed mutants are in the job summary |
| `fuzz.yml` | pull requests that change the parsers (5 minutes), `main` (20 minutes), release branches `release/**` (15 minutes), the 1st and 15th of each month (50 minutes, with a report and an issue if it crashes), on demand | the four fuzz targets; what the fuzzer learned is cached between runs |

Every action is pinned by commit hash with the tag in a comment, and every job asks for the least permission it needs, with a comment saying why. Dependabot keeps the pins, the Rust crates, the separate `fuzz/` crate and the hash-pinned Python tools in `tools/requirements-ci.txt` up to date each week; its pull requests are read like any other. To check the workflows yourself: `pip install zizmor actionlint-py`, then `actionlint` and `zizmor .github/workflows`.
