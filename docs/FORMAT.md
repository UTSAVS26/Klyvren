# Klyvren format and algorithms, version 1

Status: version 1, frozen from 0.1.0-rc.1 (not audited). This document is the specification that the code and the [test vectors](../crates/klyvren-core/vectors/vectors.json) (`crates/klyvren-core/vectors/vectors.json`) are checked against. If code and this document disagree, that is a bug in one of them.

Conventions: all integers are **big-endian**. "MUST" and "MUST NOT" are used in the RFC 2119 sense. `||` is concatenation. `u8`, `u16`, `u32`, `u64` are unsigned integers of that many bits.

## 1. Algorithms (suite 0x01)

| Job | Algorithm | Reference |
|---|---|---|
| Authenticated encryption | XChaCha20-Poly1305, 256-bit key, 192-bit nonce, 128-bit tag | draft-irtf-cfrg-xchacha, RFC 8439 |
| Password hashing | Argon2id, version 0x13, 32-byte output | RFC 9106 |
| Key derivation | HKDF-SHA-256 | RFC 5869 |
| Hash | SHA-256 | FIPS 180-4 |
| Signatures | Ed25519 ("pure", not pre-hashed), strict verification | RFC 8032 |
| Randomness | the operating system CSPRNG (`getrandom`) | |

There is exactly one algorithm per job. Nothing is negotiated. A different algorithm means a different suite id.

## 2. Keys

| Type | Size | Notes |
|---|---|---|
| `Key` | 32 bytes | symmetric key; generated from the OS CSPRNG |
| `SigningKey` | 32-byte seed | Ed25519 |
| `VerifyingKey` | 32 bytes | Ed25519 public key |
| `Signature` | 64 bytes | Ed25519 |

Implementations MUST zeroise secret key material when it is dropped (best effort, see the threat model) and MUST NOT print it in `Debug`, `Display` or error text.

## 3. Sealed blob (suite 0x01)

```
offset  size   field
0       4      magic          0x4B 0x4C 0x56 0x31   ("KLV1")
4       1      version        0x01
5       1      suite          0x01
6       1      mode           0x01 key, 0x02 passphrase
7       28     kdf block      present ONLY when mode = 0x02
                 u32 m_cost   Argon2 memory in KiB
                 u32 t_cost   Argon2 iterations
                 u32 p_cost   Argon2 lanes
                 16 bytes     salt
next    2      kem_len        u16, MUST be 0 for suite 0x01
next    kem_len  kem field    empty for suite 0x01 (reserved for hybrid suites)
next    24     nonce
next    n      ciphertext     n >= 0
last    16     tag
```

The **header** is every byte from offset 0 up to and including the kem field (everything before the nonce). Minimum blob length: key mode 49 bytes, passphrase mode 77 bytes.

### 3.1 Sealing
1. Generate a fresh 24-byte nonce from the OS CSPRNG. **No sealing API accepts a nonce from the caller.** (`klyvren_format::build_blob` takes a nonce, but it only assembles bytes; it is not a sealing function.)
2. Build the header as above.
3. `aad = header || u64(len(context)) || context`.
4. `ciphertext || tag = XChaCha20-Poly1305-Encrypt(key, nonce, aad, plaintext)`.
5. Output `header || nonce || ciphertext || tag`.

`context` is any byte string chosen by the caller (it may be empty). It is authenticated but **never stored** in the blob; the caller must supply the same value to open.

Key mode: the AEAD key is the 32-byte `Key`.
Passphrase mode: generate a 16-byte random salt, choose `m_cost`, `t_cost`, `p_cost`, and set the AEAD key to `Argon2id(password = passphrase bytes, salt, m, t, p, output length 32)`. The passphrase bytes are used exactly as supplied (no normalisation); applications SHOULD normalise text to Unicode NFKC before sealing. The Klyvren command-line tool and Python package do this for text passphrases; the Rust library does not.

Default parameters: `m_cost = 65536` (64 MiB), `t_cost = 3`, `p_cost = 1`.

The limits in section 3.3 also apply when sealing: a cost outside them is refused before any work is done, with the invalid-argument error of section 6 (it depends on no secret).

### 3.2 Opening
1. Parse the header. Reject unless: magic matches, version = 1, suite = 1, mode is 1 or 2, `kem_len` = 0, and the blob is at least the minimum length.
2. Mode 2 only: enforce the parameter limits below, then derive the key.
3. `aad` as in 3.1, then decrypt and verify the tag.
4. Any failure at any step returns **the same single opaque error** (section 6). Do not distinguish them in the return value, the error text, or the exit code. This includes a refusal under the caller's open policy (section 3.3) and a ciphertext above the size limit (section 3.4).

Reading only the front of a blob: the header and the nonce can be read and checked without the rest of the blob (`parse_header` in the reference implementation). It applies every header check of step 1 and the limits of step 2, and requires a full nonce, but it does not look at the ciphertext or the tag, so a blob cut off right after the nonce passes it. It authenticates nothing; the command-line `inspect` command uses it.

### 3.3 Passphrase parameter limits (enforced when opening and when sealing)

| Parameter | Floor | Ceiling |
|---|---|---|
| `m_cost` (KiB) | 19456 (19 MiB) | 1048576 (1 GiB) |
| `t_cost` | 2 | 100 |
| `p_cost` | 1 | 16 |

Blobs below the floor are rejected, so a tampered header cannot make a passphrase cheap to guess. Blobs above the ceiling are rejected, so a tampered header cannot make an implementation allocate unbounded memory. `m_cost` MUST be at least `8 * p_cost`, as Argon2 requires. With the floor and ceiling above this can never fail on its own (the largest `8 * p_cost` is 128, far below the smallest `m_cost`), so a test cannot reach it; the reference implementation checks it anyway so the rule still holds if the limits change.

These are the limits of the format. Because the work is done before the blob can be authenticated, an implementation SHOULD also let the caller set a lower ceiling and use a conservative default. The Klyvren library defaults to 256 MiB, 10 iterations and 4 lanes (`OpenPolicy`); this is a policy of the implementation, not part of the format. [LIMITS.md](LIMITS.md) lists every limit and default and the option that changes each one.

### 3.4 Size limit
The plaintext MUST be at most 2^32 - 1 bytes in version 1. Implementations MUST enforce this when opening as well as when sealing: a blob whose ciphertext is longer than that is rejected.

### 3.5 Spec terms and code names

The reference implementation (`klyvren-format`) uses longer names than the byte-level tables above. They mean the same thing.

| Spec term | Code name |
|---|---|
| magic | `BLOB_START_MARKER` |
| version | `BLOB_FORMAT_VERSION` |
| suite (0x01) | `ALGORITHM_SUITE_CLASSICAL` |
| mode 0x01 / 0x02 | `SEAL_MODE_RAW_KEY` / `SEAL_MODE_PASSPHRASE` |
| nonce (24 bytes) | `NONCE_SIZE_BYTES` |
| tag (16 bytes) | `AUTH_TAG_SIZE_BYTES` |
| salt (16 bytes) | `PASSWORD_SALT_SIZE_BYTES` |
| `kem_len` field (2 bytes) | `RESERVED_HYBRID_FIELD_LENGTH_SIZE_BYTES` |
| context length prefix (8 bytes) | `CONTEXT_LENGTH_PREFIX_SIZE_BYTES` |
| `m_cost` | `PasswordParams::memory_kib()`, limits `ARGON2_MIN_MEMORY_KIB` / `ARGON2_MAX_MEMORY_KIB` |
| `t_cost` | `PasswordParams::iterations()`, limits `ARGON2_MIN_ITERATIONS` / `ARGON2_MAX_ITERATIONS` |
| `p_cost` | `PasswordParams::lanes()`, limits `ARGON2_MIN_LANES` / `ARGON2_MAX_LANES` |
| kdf block | `PasswordParams` (built only with `PasswordParams::new`, which checks the limits) |
| header | `Header`, `Header::to_bytes` |
| aad | `build_associated_data` |
| split a whole blob | `parse_blob` (returns `ParsedBlob`) |
| read only header and nonce | `parse_header` (returns `ParsedHeader`) |
| assemble a blob | `build_blob` (refuses a ciphertext shorter than the tag) |

## 4. Key derivation

`derive_key(parent: Key, label: bytes) -> Key`

```
okm = HKDF-SHA-256(salt = (none), ikm = parent, info = "klyvren v1 derive" || 0x00 || label, L = 32)
```

`label` MUST be 1 to 255 bytes. The output is a `Key`; raw derived bytes are never exposed.

## 5. Hash and signatures

`sha256(data) -> 32 bytes`: plain SHA-256.

Signing is detached and domain-separated. The Ed25519 message is:

```
sig_input = "KLYVREN-SIG-V1" || 0x00 || u64(len(context)) || context || message
```

`signature = Ed25519-Sign(signing_key, sig_input)`. Verification MUST use strict Ed25519 verification (rejecting non-canonical signatures and small-order keys). Verification success is a unit result; every failure is the same opaque error. A signature made under one `context` MUST NOT verify under another. The vectors list `signature_must_fail` holds signatures that a strict verifier refuses: `S` shifted by the group order, a small-order public key, and a small-order or non-canonical `R`.

## 6. Errors

There is one error value, with a fixed message `klyvren: operation failed`. It carries no detail about which step failed. Programming-mistake errors that happen before any secret is touched (for example an empty `label`) MAY use a separate invalid-argument error, which never depends on secret data.

## 7. Key files (command-line tool only)

Plain text, one line:

```
KLYVREN-KEY-V1 <base64url, no padding, 32 bytes>
KLYVREN-SIGNING-KEY-V1 <base64url, no padding, 32-byte seed>
KLYVREN-VERIFYING-KEY-V1 <base64url, no padding, 32 bytes>
KLYVREN-SIGNATURE-V1 <base64url, no padding, 64 bytes>
```

Secret key files MUST be created with owner-only permissions and MUST NOT overwrite an existing file.

## 8. Versioning and the reserved hybrid fields

- A decoder MUST reject any version, suite or mode it does not know. There is no "best effort" parsing.
- Suite `0x01` is classical. Suite `0x02` is **reserved** for the hybrid suite (X25519 + ML-KEM-768); it is not defined in this document and MUST NOT be accepted by version-1 implementations.
- The `kem_len` and kem field exist so a hybrid suite can carry its encapsulated key without changing the layout of the rest of the blob.
