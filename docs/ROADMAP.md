# Roadmap to 1.0.0

Status: 0.1, experimental, not audited. This page says what version 1.0.0 contains, what it does not, and what must be true before each release on the way. The work is tracked in the GitHub milestones with the same names.

## 1. What 1.0.0 contains

- Sealing and opening with a key or a passphrase, in one blob format (version 1, suite 1: XChaCha20-Poly1305, Argon2id, HKDF-SHA-256, SHA-256, Ed25519). See [FORMAT.md](FORMAT.md).
- Hashing, key derivation and signing with a context.
- The same operations in the Rust crates, the Python package and the command-line tool ([API.md](API.md)).
- The promises in [COMPATIBILITY.md](COMPATIBILITY.md) and [STABILITY.md](STABILITY.md): old blobs keep opening, and interfaces change only through the deprecation steps.
- The claims in [THREAT_MODEL.md](THREAT_MODEL.md), each with a check, and the review documents in [REVIEW_GUIDE.md](REVIEW_GUIDE.md).
- Releases built from a signed tag with attested binaries and software bills of materials.

Stable means the interfaces, behaviour and file format are stable. It does not mean the cryptography can be declared permanently secure.

## 2. What 1.0.0 does not contain

- **Post-quantum or hybrid encryption.** Suite 2 is reserved for it in the format. It is not defined, and a version-1 program refuses it.
- **Cloud key management.** There is no connection to a key management service, a hardware token or an operating-system key store.
- **A graphical interface.**
- **Key rotation, key recovery or key sharing.** See [KEY_LIFECYCLE.md](KEY_LIFECYCLE.md). A lost key or passphrase cannot be recovered.
- **Streaming of data larger than memory.** The library seals and opens whole buffers up to 2^32 − 1 bytes.
- **Protection from a compromised machine, side channels and rollback of whole blobs.** See section 4 of the threat model.

## 3. Release gates

Each release is made only when every box in its issue is ticked, the milestone has no open issue, and the release workflow passes from a clean signed tag.

### 0.1.0-alpha.3 (milestone `0.1.0-alpha.3`)

- [x] Security and correctness fixes (issue 8)
- [x] Cryptographic assurance: specification check, key and nonce review, fuzzing (issue 9)
- [x] The API, command line and compatibility promises are written (issue 10)
- [x] Production-grade testing (issue 11)
- [x] Documentation, quick start and examples (issue 12)
- [x] Supply-chain security, release automation and scan workflows (issue 13)

### 0.1.0-beta.1

- [x] Every issue in the alpha.3 milestone is closed and alpha.3 is published and verified
- [ ] Public API and file format are settled and the documentation is complete
- [ ] Outside Rust and Python developers have tried real integrations and their feedback is fixed
- [ ] All critical and high defects are resolved

### 0.1.0-rc.1 (API and format freeze)

- [ ] Every issue in the beta.1 milestone is closed and no critical or high defect is known
- [ ] Extended fuzzing and regression testing finished with no open finding
- [ ] An independent security review has started or finished, and every finding is fixed or documented
- [ ] The public API and file format are frozen and the semantic-version check is a required check

### 1.0.0

- [ ] No known unresolved critical or high security issue, and the independent review is complete
- [ ] Rust, Python and the command line pass the interoperability tests
- [ ] Every install path (crates.io, PyPI, binaries, source package) passes `scripts/verify_release.sh`
- [ ] Compatibility guarantees, threat model, security policy and limitations are published
- [ ] Outside testers have verified the installation and quick-start instructions
- [ ] No known data-loss, silent-corruption or unsafe-default issue
