# Klyvren threat model, version 1

Status: 0.1.0-rc.1, open to independent review. Klyvren is unaudited. This document states what it tries to protect, against whom, and what it does **not** protect. Claims here are the ones tests and vectors are written to check.

## 1. What is protected

Data that an application seals with a Klyvren key or passphrase, and signatures made with a Klyvren signing key.

## 2. Who we defend against

An attacker who can:
- read, copy, modify, truncate, reorder or replace sealed blobs and signatures (storage, network, backups);
- try keys or passphrases offline against a captured blob;
- supply malformed or hostile blobs to an application that opens them;
- watch how an application reacts to failures (error messages, return codes);
- see the application's logs, crash reports and panic messages.

## 3. Security claims and how each is checked

| # | Claim | Checked by |
|---|---|---|
| C1 | Without the key (or passphrase) an attacker learns nothing about the plaintext except its approximate length and the blob header | AEAD vectors, spec |
| C2 | Any change to a blob is detected on open: every single-byte flip, every truncation, header changes included | tamper-case vectors, unit and property tests, the adversarial tests (a blob cut short at every length is refused), the saved hostile inputs replayed on every test run, fuzzing |
| C3 | A blob sealed under one `context` does not open under another | tests, vectors |
| C4 | The header (version, suite, mode and, in passphrase mode, the Argon2 settings and salt) is covered by the authentication tag, so a blob cannot be downgraded to another mode or suite. Today this binding is redundant: every header byte is either fixed by the parser or is an input to key selection or key derivation, so a changed header is refused or gives a different key. The binding is kept for future suites, where a header field may no longer be fixed | `the_tag_covers_every_byte_of_the_header_and_the_context` (`klyvren-core/tests/header_is_authenticated.rs`), which runs the cipher by hand over a real blob; `key_mode_header_bytes_are_fixed_except_the_mode` and `passphrase_mode_header_bytes_are_fixed_except_the_mode_settings_and_salt` (`klyvren-format/tests/header_bytes_are_fixed_or_key_inputs.rs`); vectors |
| C5 | A tampered passphrase header cannot weaken the password hash below the published floor, or demand more than the format ceiling. Applications also open under an `OpenPolicy` (default 256 MiB, 10 passes, 4 lanes) that is checked before any Argon2 work | parameter-limit tests, the adversarial tests (settings at and just outside each limit), open-policy tests, and `a_header_rewritten_outside_the_limits_does_not_parse` and `a_header_rewritten_outside_the_limits_is_refused_before_argon2_runs` (`klyvren-core/tests/weakened_header_refusal.rs`), which rewrite the settings of a real blob below the floor and above the ceiling |
| C6 | Nonces are never reused through the API: every seal draws a fresh 192-bit random nonce, the caller cannot supply one | code review; `ten_thousand_seals_never_repeat_a_nonce` (key mode; passphrase mode draws its nonce through the same function); documentation tests showing no exported function takes a nonce |
| C7 | All failures on open and verify look the same: one error value, one message, one exit code (how long a failure takes is not part of this claim; see section 4) | tests (error equality), `every_way_of_failing_to_open_gives_the_same_error_and_text` (`klyvren-core/tests/open_failures_indistinguishable.rs`: about thirty broken blobs and signatures, equal in value, `Display` and `Debug`), `blob_over_the_open_limit_fails_like_a_wrong_passphrase` and `blob_of_the_other_mode_is_refused`, CLI tests |
| C8 | Secret keys are zeroised on drop on a best-effort basis and never appear in `Debug`, `Display`, logs or error text | tests, code review |
| C9 | A signature is bound to its `context` and is not valid for another context or another protocol | tests, vectors; strict verification (refusing a shifted `S`, small-order keys and small-order `R`) by `klyvren-core/tests/strict_signatures.rs` and the `signature_must_fail` vectors |
| C10 | The randomness source is the OS CSPRNG; if it fails, the operation fails (fail closed) | code review; `failed_random_source_gives_no_bytes`, `sealing_fails_if_the_random_source_fails` and `passphrase_sealing_fails_if_the_random_source_fails` (key and signing key generation call the random function directly and are covered by code review only) |
| C11 | The command-line tool never overwrites a file or follows a symbolic link at the output path, writes files all or nothing, and creates decrypted output readable by its owner only (Unix) | file-handling tests |

## 4. What Klyvren does NOT protect against

- **A compromised machine.** Malware, a malicious operating system, a debugger, or a hypervisor can read keys and plaintext from memory.
- **Memory remnants.** Zeroising is best effort. Swap files, hibernation, core dumps and copies made by the language runtime are not covered. Memory locking is not part of 0.1.
- **Python specifics.** Python `bytes` and `str` objects are immutable and cannot be wiped, so keys and passphrases held in Python may stay in memory until garbage-collected. Use the CLI or the Rust library for stronger hygiene.
- **Weak passphrases.** Argon2id slows guessing; it cannot rescue "password123".
- **Side channels** beyond what the underlying audited crates provide. Klyvren makes no independent constant-time claim in 0.1, has not been tested for timing leaks, and does not defend against cache, power or fault attacks.
- **Rollback and replay of whole blobs.** An attacker can replace a blob with an older valid blob sealed under the same key and context. Callers who need freshness must bind a version or counter into the `context`.
- **Forward secrecy.** Anyone who later obtains the key can open every blob sealed under it. Key rotation is not provided in 0.1.
- **Key commitment.** XChaCha20-Poly1305 is not key-committing: an attacker who chooses the keys can in principle build one blob that opens under two different keys and gives two different plaintexts. A successful open therefore proves that the holder of that key could have sealed the blob, not that it was the only key that fits. An application that needs to know which key was used must put the key's identity into the `context`.
- **Timing of refusals.** A blob whose header is malformed, or asks for more Argon2 work than the open policy allows, is refused straight away. A blob with a wrong passphrase is refused only after Argon2 has run, so it takes longer. Someone who can time the refusals can tell these cases apart, but each of them depends only on bytes anyone can read in the header, never on the key or the passphrase. No timing difference that depends on a secret is claimed, and none has been tested for.
- **Metadata.** The blob reveals its approximate length, that it is a Klyvren blob, its mode, and (in passphrase mode) the Argon2 parameters and salt.
- **Key distribution and storage.** How keys are shared, stored and backed up is up to the application.
- **A lost key or passphrase.** There is no recovery. Klyvren stores no copy of a key or passphrase, has no reset and no back door, so a blob whose key or passphrase is lost is lost for good. This is a consequence of claims C1 and C2, not a gap. Backing up keys is the application's job.
- **Quantum computers.** Grover's algorithm roughly halves the effective strength of a symmetric key, so a 256-bit key keeps about 128 bits of security against a quantum attacker, which is expected to be enough. SHA-256 and HKDF-SHA-256 keep a comparable margin against known quantum attacks; Argon2id is not meaningfully helped by a quantum computer. **Ed25519 signatures are not quantum-resistant:** Shor's algorithm would break them. Hybrid and post-quantum suites are planned for a later release.
- **Denial of service.** Very large inputs use proportional memory and time. A blob header can only demand Argon2 work up to the open policy (default 256 MiB, 10 passes, 4 lanes) and never more than the format ceiling; it cannot bound the work an application chooses to do. The command-line tool refuses inputs above 4096 MiB unless `--max-input-mib` says otherwise. Every limit and default is listed in [LIMITS.md](LIMITS.md).
- **Different bytes for the same typed passphrase.** The library uses passphrase bytes exactly as given. The command-line tool and the Python package normalise text to Unicode NFKC first, so a passphrase typed with different Unicode forms still matches. A program that uses the Rust library directly with raw text must normalise it itself, or a blob may not open on another system.
- **Misuse of the application's own context, logging or error handling** around Klyvren.

## 5. Assumptions

- The vetted libraries Klyvren calls (RustCrypto crates, `ed25519-dalek`, `argon2`) implement their algorithms correctly.
- The operating system random generator works and is not compromised.
- The compiler and standard library behave correctly.
- Keys are generated by Klyvren (or an equally strong source), not chosen by humans.

## 6. Review status

Not independently reviewed. Reviewers are invited to attack sections 3 and 4 first: a missing claim, a claim without a check, or a non-goal that should be a goal.
