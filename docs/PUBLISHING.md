# Publishing a release

For the maintainer. Nothing here needs a token to be stored in the repository or given to anyone else.

## Before the first public release

Done for 0.1.0-alpha.1:

- [x] The early commit history had a personal email address, so the public repository was started from a single clean commit.
- [x] Two-factor authentication is on for GitHub, crates.io and PyPI.
- [x] Trademark search for the name "Klyvren" (software, classes 9 and 42) is done.
- [x] The repository is public, branch protection is on, and private vulnerability reporting and secret scanning are enabled.

Still open:

- [ ] Outside reviewers have been invited to read `docs/FORMAT.md` and `docs/THREAT_MODEL.md` (see section 6 of the threat model).
- [ ] Every release: `scripts/check.sh` passes, and so do the CI jobs `python`, `vectors` and `package`.
- [ ] Every release: run the fuzz workflow (`gh workflow run fuzz.yml`) and read the result before tagging.

## Rust (crates.io)

The `Release` workflow publishes the crates with crates.io trusted publishing (no token is stored). The upload only starts after a repository admin approves the `crates-io` environment.

One-time setup:
1. On crates.io, open each of the four crates (`klyvren-format`, `klyvren-core`, `klyvren`, `klyvren-cli`), go to Settings, Trusted Publishing, and add a GitHub publisher: owner `UTSAVS26`, repository `Klyvren`, workflow `release.yml`, environment `crates-io`.
2. In the GitHub repository settings create an environment named `crates-io` and add the repository admin as a required reviewer. The `publish-crates` job then waits until that admin approves it.

The job runs `cargo publish --workspace --locked`, which publishes in dependency order. The Python crate is not published to crates.io. A published version can be yanked but never deleted, so run the rehearsal first:
```
cargo publish --workspace --dry-run --locked    # publishes nothing
```

Manual fallback (if trusted publishing is not set up): create a token at <https://crates.io/settings/tokens> limited to "publish-new" and "publish-update", run `cargo login`, then `cargo publish --workspace --locked` from a clean checkout of the tagged commit, and revoke the token afterwards.

## Python (PyPI)

Wheels are built by the `Release` workflow when a tag is pushed, and uploaded with PyPI trusted publishing (no password or token is stored).

One-time setup:
1. On <https://pypi.org/manage/account/publishing/> add a **pending publisher**: project `klyvren`, owner `UTSAVS26`, repository `Klyvren`, workflow `release.yml`, environment `pypi`.
2. In the GitHub repository settings create an environment named `pypi` and add the repository admin as a required reviewer, so every upload needs admin approval.

## Cut the release

```
git switch main && git pull --ff-only
git tag -s v0.1.0-alpha.2 -m "Klyvren 0.1.0-alpha.2"   # signed tag
git push origin v0.1.0-alpha.2
```
The `Release` workflow first runs a gate: the tag must be a signed annotated tag that GitHub verifies, on `main`, with passing CI, and its version must match `Cargo.toml` and `pyproject.toml`. Then it builds wheels (Linux, macOS, Windows), a source distribution, the `klyvren` program and a software bill of materials, runs each wheel and program once before attesting it, and waits for admin approval of the `pypi` and `crates-io` environments before uploading to PyPI and crates.io.

Finally: create a GitHub release from the tag, attach the binaries from the workflow run, and move the `CHANGELOG.md` entry from "unreleased" to the release date.

## After publishing

- Run `scripts/verify_release.sh VERSION` (for example `scripts/verify_release.sh 0.1.0-alpha.3`). It installs the release from crates.io and PyPI in clean temporary folders, runs `self-test` on both, compares the vectors hash with the file inside the published crate, checks the build attestation of every program of the GitHub release and that every software bill of materials is a CycloneDX file, and runs the program for your system. It needs `gh` signed in. It must print `Release VERSION verified.` Run it again on another system to check that system's program.
- Check the three install commands from the README on a clean machine: `cargo add klyvren`, `pip install klyvren`, and `cargo install klyvren-cli`. While the only published version is a pre-release, plain `pip install klyvren` installs it; once a stable version exists, pre-releases need `pip install --pre klyvren`.
- Run `klyvren self-test` and `python tools/verify_vectors.py` against the published versions.
