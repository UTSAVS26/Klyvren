# Verify Klyvren yourself

You do not have to trust the authors. This guide lets you check the main claims in about ten minutes. It also says what the checks do **not** prove.

## 1. Read the specification
- [docs/FORMAT.md](FORMAT.md): the exact bytes and algorithms. Everything below is checked against it.
- [docs/THREAT_MODEL.md](THREAT_MODEL.md): what is claimed (C1 to C10) and what is not.

## 2. Run the built-in self-test
```
klyvren self-test         # command-line tool
cargo test --workspace    # from a source checkout
python -c "import klyvren; print(klyvren.self_test())"
```
All three run the same vectors from `crates/klyvren-core/vectors/vectors.json` and print how many passed and the SHA-256 of the vector files, so you can compare the hash with the one in the repository.

## 3. Check the vectors with different software
`tools/verify_vectors.py` reads the vector file and re-checks every blob, hash, derived key and signature using only other software (PyNaCl, which wraps libsodium, and Python's standard library) and a short independent reference implementation in `tools/klyvren_reference.py`. It shares no code with Klyvren. It also checks that every `must_fail` blob is rejected.
```
pip install pynacl==1.6.2
python tools/verify_vectors.py
```
To regenerate the vectors and confirm the file in the repository is what the reference code produces: `python tools/generate_vectors.py && git diff --exit-code`.

## 4. Check where the release came from
- The source is a signed git tag. `git verify-tag <tag>`.
- Every file of the GitHub release (programs, wheels, source archive, software bills of materials, `SHA256SUMS`) has a build attestation: `gh attestation verify <file> --repo UTSAVS26/Klyvren --signer-workflow UTSAVS26/Klyvren/.github/workflows/release.yml --source-ref refs/tags/v<version>`.
- The upload to crates.io is not attested; only the GitHub files are. The crates.io source is compared with the tag by `scripts/verify_release.sh`, which checks the vectors file inside the published crate.
- PyPI releases are published by trusted publishing from this repository's CI. The PyPI files are not attested on their own; `scripts/verify_release.sh` compares their names and SHA-256 with the attested files of the GitHub release.
- `cargo build --locked` uses the committed `Cargo.lock`; `cargo deny check` and `cargo audit` show the dependency policy and known advisories.

## 5. Rebuild from source
```
git clone https://github.com/UTSAVS26/Klyvren.git
cd Klyvren
scripts/check.sh
```

## What these checks prove, and what they do not
They show that the code matches the specification on the published vectors, rejects every tamper case in the vector set, and that the artifacts come from this repository's CI. They do **not** prove the absence of bugs, constant-time behaviour, or that the underlying libraries are flawless, and they are not a substitute for an independent audit. Bit-for-bit reproducible builds are not claimed.
