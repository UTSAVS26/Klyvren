// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Every fixed number in the wire format lives here, each with its meaning.
//!
//! Nothing else in this crate hard-codes a magic number. If a value is part of
//! the file format it is defined once, in this file, so that the code, the
//! tests and `docs/FORMAT.md` cannot drift apart.
//!
//! Naming: a name says what the value is and its unit, for example
//! `NONCE_SIZE_BYTES` or `ARGON2_MAX_MEMORY_KIB`.
//!
//! The sections below follow the order of a sealed blob:
//! 1. identification (magic, version, suite, mode),
//! 2. sizes of the fixed-length fields,
//! 3. the password (Argon2) limits that are enforced when opening,
//! 4. the password (Argon2) defaults used when sealing.

// ---------------------------------------------------------------------------
// 1. Identification
// ---------------------------------------------------------------------------

/// The first four bytes of every blob: the ASCII text `KLV1`.
/// A reader checks them first to tell a Klyvren blob from unrelated data.
pub const BLOB_START_MARKER: [u8; 4] = *b"KLV1";
/// Version of the blob layout that this crate writes and accepts.
/// A blob with any other version is rejected, never guessed at.
pub const BLOB_FORMAT_VERSION: u8 = 1;

/// Header value meaning "the classical set of algorithms": XChaCha20-Poly1305
/// for encryption, Argon2id for passwords, HKDF-SHA-256 and Ed25519.
/// The blob stores this one number instead of algorithm names, so nothing is
/// negotiated and nobody can switch a blob to a weaker algorithm.
/// The value 2 is reserved for the future hybrid (classical + quantum-safe) set.
pub const ALGORITHM_SUITE_CLASSICAL: u8 = 1;

/// Header value meaning "sealed directly with a 32-byte key".
pub const SEAL_MODE_RAW_KEY: u8 = 1;
/// Header value meaning "sealed with a key derived from a passphrase".
pub const SEAL_MODE_PASSPHRASE: u8 = 2;

// ---------------------------------------------------------------------------
// 2. Sizes of fixed-length fields
// ---------------------------------------------------------------------------

/// Size of the nonce in bytes. The nonce is a random value, different for every
/// blob, that the cipher needs. It is stored in the blob and is not secret.
pub const NONCE_SIZE_BYTES: usize = 24;
/// Size of the authentication tag in bytes. The tag proves the blob was not
/// modified or forged; it sits at the very end of the blob.
pub const AUTH_TAG_SIZE_BYTES: usize = 16;
/// Size of the password salt in bytes. The salt is random and stored in the
/// header of passphrase blobs, so the same passphrase gives a different key
/// every time.
pub const PASSWORD_SALT_SIZE_BYTES: usize = 16;

/// Size in bytes of the header field that gives the length of the extra
/// hybrid-key data (called `kem_len` in the spec). It is reserved for the
/// future hybrid algorithm set and is always zero in the classical one.
pub const RESERVED_HYBRID_FIELD_LENGTH_SIZE_BYTES: usize = 2;
/// Size in bytes of the number that records the context's length inside the
/// authenticated data (a big-endian `u64`; see
/// [`crate::associated_data::build_associated_data`]).
pub const CONTEXT_LENGTH_PREFIX_SIZE_BYTES: usize = 8;

// ---------------------------------------------------------------------------
// 3. Password (Argon2) limits, enforced when a blob is opened
// ---------------------------------------------------------------------------

// The minimums stop a tampered header from making a passphrase cheap to
// guess; the maximums stop it from forcing a huge memory allocation.

/// Smallest accepted Argon2 memory cost, in KiB (19 MiB).
pub const ARGON2_MIN_MEMORY_KIB: u32 = 19_456;
/// Largest accepted Argon2 memory cost, in KiB (1 GiB).
pub const ARGON2_MAX_MEMORY_KIB: u32 = 1_048_576;
/// Smallest accepted Argon2 iteration count.
pub const ARGON2_MIN_ITERATIONS: u32 = 2;
/// Largest accepted Argon2 iteration count.
pub const ARGON2_MAX_ITERATIONS: u32 = 100;
/// Smallest accepted Argon2 lane count.
pub const ARGON2_MIN_LANES: u32 = 1;
/// Largest accepted Argon2 lane count.
pub const ARGON2_MAX_LANES: u32 = 16;
/// Argon2 requires `memory_kib >= ARGON2_MIN_MEMORY_KIB_PER_LANE * lanes`.
pub const ARGON2_MIN_MEMORY_KIB_PER_LANE: u32 = 8;

// ---------------------------------------------------------------------------
// 4. Password (Argon2) defaults, used when sealing a new blob
// ---------------------------------------------------------------------------

/// Default Argon2 memory cost for new blobs, in KiB (64 MiB).
pub const ARGON2_DEFAULT_MEMORY_KIB: u32 = 65_536;
/// Default Argon2 iteration count for new blobs.
pub const ARGON2_DEFAULT_ITERATIONS: u32 = 3;
/// Default Argon2 lane count for new blobs.
pub const ARGON2_DEFAULT_LANES: u32 = 1;
