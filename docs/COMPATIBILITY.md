# Compatibility

This page says which blobs, keys and signatures keep working across versions of Klyvren, and what to do when they do not. For the promises about the Rust, Python and command-line interfaces, see [STABILITY.md](STABILITY.md).

## 1. Format versions

Every blob starts with the four bytes `KLV1`, then a version byte, a suite byte and a mode byte. [FORMAT.md](FORMAT.md) defines them.

| Field | Values in use | Reserved |
|---|---|---|
| Version | 1 | every other number |
| Suite | 1 (classical: XChaCha20-Poly1305, Argon2id, HKDF-SHA-256, Ed25519) | 2 (planned hybrid suite) |
| Mode | 1 (key), 2 (passphrase) | every other number |

A program refuses a blob whose version, suite or mode it does not know. It never guesses. The refusal is the same single error as a wrong key.

## 2. What keeps working

From 1.0.0 on:

- Every release of the 1.x series opens every blob sealed by any earlier release of the 1.x series, in both modes, with the same key or passphrase and context.
- Every release of the 1.x series accepts every key file, signing key file, verifying key file and signature file written by any earlier 1.x release.
- A release never changes how existing blobs are read. A change to the format means a new version or suite number, and old numbers stay readable.
- Blobs sealed by the Rust library, the Python package and the command line open in each other. The interoperability check in continuous integration seals with one and opens with another, on Linux, macOS and Windows.
- The published test vectors (`crates/klyvren-core/vectors/vectors.json`) stay valid. A new release may add vectors and never changes or removes one.

Before 1.0.0 (the 0.1 pre-releases) none of this is promised. Between pre-releases the format has not changed so far, and any change is listed in [CHANGELOG.md](../CHANGELOG.md).

## 3. What does not carry over

- **Newer blobs in older programs.** A blob sealed with a newer version or suite does not open in a program that does not know it. Update the program.
- **Key sizes and algorithms of the old release line.** After a new suite exists, the old suite stays readable; whether it is still offered for sealing is stated in the changelog of that release.
- **Passphrases typed as text.** The command line and Python normalise text passphrases to Unicode NFKC before use; the Rust library uses the bytes it is given. A passphrase with characters that have more than one Unicode form can fail to open on another tool unless it is normalised the same way. See the alpha.2 entry in the changelog.
- **Yanked releases.** A yanked release is withdrawn because of a defect. Its blobs still open with later releases, but seal again with a current release.

## 4. Moving to a new version or suite

When a new version or suite is released:

1. Update the program. The new program opens old blobs and, by default, seals new ones in the newest format.
2. To change old data, open each blob with the old key and seal the plaintext again. There is no in-place conversion, because the blob is authenticated end to end.
3. Keep the old program until every blob has been converted, if any blob has to be read by systems that are not updated yet.

The same steps apply when a key is replaced: open with the old key, seal with the new one. Klyvren has no key rotation command in 0.1; [KEY_LIFECYCLE.md](KEY_LIFECYCLE.md) describes the manual steps.

## 5. Supported versions of the toolchain

- **Rust:** the minimum supported Rust version is 1.98. Continuous integration builds with it on every change.
- **Python:** 3.9 and later, on Linux, macOS and Windows.
- **Platforms:** the command-line binaries are built for Linux, macOS and Windows. The file-link and permission checks of the command line (never follow a link, owner-only output) run on Linux and macOS.
