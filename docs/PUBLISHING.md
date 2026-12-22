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

## Rust (crates.io)

1. Create an API token at <https://crates.io/settings/tokens> limited to "publish-new" and "publish-update". Log in once with `cargo login`.
2. From a clean checkout of `main`, on the commit you will tag:
   ```
   cargo publish --workspace --dry-run --locked    # rehearsal, publishes nothing
   cargo publish --workspace --locked              # publishes in dependency order
   ```
   This publishes `klyvren-format`, `klyvren-core`, `klyvren` and `klyvren-cli`. The Python crate is not published to crates.io.
3. A published version can be yanked but never deleted, so check the dry run first.
4. Afterwards revoke or expire the token.

## Python (PyPI)

Wheels are built by the `Release` workflow when a tag is pushed, and uploaded with PyPI trusted publishing (no password or token is stored).

One-time setup:
1. On <https://pypi.org/manage/account/publishing/> add a **pending publisher**: project `klyvren`, owner `UTSAVS26`, repository `Klyvren`, workflow `release.yml`, environment `pypi`.
2. In the GitHub repository settings create an environment named `pypi` (you may add yourself as a required reviewer so every upload needs a click).

## Cut the release

```
git switch main && git pull --ff-only
git tag -s v0.1.0-alpha.1 -m "Klyvren 0.1.0-alpha.1"   # signed tag
git push origin v0.1.0-alpha.1
```
The `Release` workflow builds wheels (Linux, macOS, Windows), a source distribution and the `klyvren` program, records build attestations, and uploads the Python files to PyPI. Then publish the Rust crates as above.

Finally: create a GitHub release from the tag, attach the binaries from the workflow run, and move the `CHANGELOG.md` entry from "unreleased" to the release date.

## After publishing

- Check the three install commands from the README on a clean machine: `cargo add klyvren`, `pip install klyvren`, and `cargo install klyvren-cli`. While the only published version is a pre-release, plain `pip install klyvren` installs it; once a stable version exists, pre-releases need `pip install --pre klyvren`.
- Run `klyvren self-test` and `python tools/verify_vectors.py` against the published versions.
