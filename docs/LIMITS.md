# Limits and defaults

Status: 0.1.0-rc.1, release candidate, not audited. Every size, count and default in Klyvren is listed here, with the place that sets it and the option that changes it. If this page and the code disagree, that is a bug in one of them. The constants live in `crates/klyvren-format/src/constants.rs`, `crates/klyvren-core/src/constants.rs` and `crates/klyvren-cli/src/constants.rs`.

Two kinds of limit appear below:

- **Format limits** are part of the file format. Every implementation enforces them, and no option raises them.
- **Policy limits** and **defaults** belong to this implementation. An option changes them, within the format limits.

## 1. Passphrase hashing (Argon2id)

A passphrase blob stores the Argon2id settings that were used. The work runs before the blob can be authenticated, so the settings are limited at both ends.

| Setting | Format floor | Format ceiling | Default when sealing | Default open policy | Change when sealing | Change when opening |
|---|---|---|---|---|---|---|
| Memory | 19,456 KiB (19 MiB) | 1,048,576 KiB (1 GiB) | 65,536 KiB (64 MiB) | 262,144 KiB (256 MiB) | Rust: `PassphraseCost.memory_kib`. Python: `memory_mib`. Command line: `--memory-mib` | Rust: `OpenPolicy.max_memory_kib`. Python: `max_memory_mib`. Command line: `--max-memory-mib` |
| Iterations | 2 | 100 | 3 | 10 | Rust: `PassphraseCost.iterations`. Python: `iterations`. Command line: `--iterations` | Rust: `OpenPolicy.max_iterations`. Python: `max_iterations`. Command line: `--max-iterations` |
| Lanes | 1 | 16 | 1 | 4 | Rust: `PassphraseCost.lanes`. Python: `lanes`. Command line: `--lanes` | Rust: `OpenPolicy.max_lanes`. Python: `max_lanes`. Command line: `--max-lanes` |

Rules:
- Memory must be at least 8 KiB for each lane (a rule of Argon2). The format enforces it.
- Sealing refuses settings outside the format floor and ceiling. Opening refuses a blob whose settings are outside them, then refuses one that is above the open policy, before any Argon2 work is done. Both refusals give the same single error as a wrong passphrase.
- The sealing options for passphrase settings apply only with a passphrase. The command line refuses them together with a key file.
- The open policy is a safety measure for blobs of unknown origin. Raise a limit only for blobs sealed with heavier settings by a trusted source. In Rust, use `open_with_passphrase_and_policy`; `open_with_passphrase` always applies the default policy.

## 2. Sizes of data

| Limit | Value | Where it applies | Change it |
|---|---|---|---|
| Largest plaintext | 4,294,967,295 bytes (2^32 - 1) | Format limit. Sealing refuses more, and opening refuses a blob whose ciphertext is longer | Cannot be changed |
| Smallest sealed blob | 49 bytes in key mode, 77 bytes in passphrase mode | Format. Anything shorter is rejected when parsing | Cannot be changed |
| Largest input read into memory | 4096 MiB (4,294,967,296 bytes) | Command line: `seal`, `open`, `sign`, `verify`. A larger input is refused before anything is written | Command line: `--max-input-mib` (any whole number of MiB; the library still refuses a plaintext over 2^32 - 1 bytes) |
| Input to `hash` | No limit | Command line `hash` reads the input in 64 KiB pieces and keeps only the running hash | Not applicable |
| Bytes read by `inspect` | 64 bytes from the start of the file | Command line `inspect` reads the header and nonce only. The total size comes from the file's metadata, and is reported as not known for standard input | Cannot be changed |
| Key, signature and passphrase files | 4096 bytes | Command line. A larger file is refused | Cannot be changed |
| Context | No limit | Library and command line. The context is not stored in the blob; only its length (8 bytes) is part of the authenticated data (FORMAT.md section 3.1) | Not applicable |
| Python | No separate limit | The Python functions take `bytes` or `bytearray` and are bound only by the 2^32 - 1 limit and by memory | Not applicable |

## 3. Keys, labels and fixed sizes

| Item | Size | Notes |
|---|---|---|
| Symmetric key | 32 bytes | |
| Signing key seed | 32 bytes | |
| Verifying key | 32 bytes | |
| Signature | 64 bytes | |
| Nonce | 24 bytes | Drawn fresh for every seal; no function accepts one from outside |
| Authentication tag | 16 bytes | |
| Argon2 salt | 16 bytes | Drawn fresh for every passphrase seal |
| Derivation label | 1 to 255 bytes | An empty or longer label is refused with the invalid-argument error |
| SHA-256 hash | 32 bytes | |

## 4. What the limits do not cover

- A caller that has the whole input in memory uses memory in proportion to it. The format and the open policy limit what a hostile blob can demand, not what an application chooses to do.
- The command-line limit counts input bytes. Sealing and opening also use memory for the output, so a large file needs several times its size in free memory.
- Argon2 time depends on the machine. The defaults suit most computers; measure before raising them.

See also [THREAT_MODEL.md](THREAT_MODEL.md) (denial of service) and [FORMAT.md](FORMAT.md) section 3.3.
