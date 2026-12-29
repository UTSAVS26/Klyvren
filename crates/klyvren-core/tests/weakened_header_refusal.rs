// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A passphrase blob whose header was rewritten to a weaker (or heavier) cost
//! than the format allows is refused before Argon2 runs.
//!
//! These tests check claim C5 of `docs/THREAT_MODEL.md`. Each blob here is a
//! real, correctly sealed blob whose header fields were rewritten by hand, so
//! the only thing wrong with it is the one rewritten setting. (The blob in
//! the older unit test `a_blob_with_weakened_header_is_rejected_on_open` has a
//! zero tag and would fail authentication whatever its header said.)
//!
//! Two proofs are used. The parser test shows, without any timing, that the
//! rewritten header does not parse, and the parser runs before Argon2. The
//! timing test shows that opening the rewritten blob takes a small fraction of
//! the time the same blob takes when Argon2 does run.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::time::{Duration, Instant};

use klyvren_core::{
    Error, OpenPolicy, PassphraseCost, open_with_passphrase_and_policy,
    seal_with_passphrase_and_cost,
};
use klyvren_format::constants::{
    ARGON2_MAX_ITERATIONS, ARGON2_MAX_LANES, ARGON2_MAX_MEMORY_KIB, ARGON2_MIN_ITERATIONS,
    ARGON2_MIN_LANES, ARGON2_MIN_MEMORY_KIB,
};
use klyvren_format::parse_blob;

const PASSPHRASE: &[u8] = b"correct horse battery staple";
const WRONG_PASSPHRASE: &[u8] = b"not the passphrase";
const CONTEXT: &[u8] = b"weakened header tests";

/// Where each setting starts in a passphrase blob (section 3 of `docs/FORMAT.md`).
const MEMORY_OFFSET: usize = 7;
const ITERATIONS_OFFSET: usize = 11;
const LANES_OFFSET: usize = 15;
const WORD_SIZE_BYTES: usize = 4;

/// Memory used by the blobs that make the timing test visible: 64 MiB, so a run of Argon2 at this setting is clearly slower
/// than reading a header.
const HEAVY_MEMORY_KIB: u32 = 65_536;
/// Argon2 must take at least this long in these tests, or the comparison proves nothing.
const MINIMUM_HASHING_TIME: Duration = Duration::from_millis(10);
/// A refused blob must take less than this fraction of the time Argon2 needs.
const REFUSAL_TIME_DIVISOR: u32 = 4;

/// A policy that allows everything the format allows, so that a refusal can
/// only come from the format limits and never from the policy.
fn permissive_policy() -> OpenPolicy {
    OpenPolicy::new()
        .with_max_memory_kib(u32::MAX)
        .with_max_iterations(u32::MAX)
        .with_max_lanes(u32::MAX)
}

/// Which setting of the header is rewritten.
#[derive(Clone, Copy, Debug)]
enum Setting {
    Memory,
    Iterations,
    Lanes,
}

impl Setting {
    const fn offset(self) -> usize {
        match self {
            Self::Memory => MEMORY_OFFSET,
            Self::Iterations => ITERATIONS_OFFSET,
            Self::Lanes => LANES_OFFSET,
        }
    }
}

/// One rewritten blob: the cost it was really sealed with, the setting that is
/// rewritten afterwards, and the value written.
struct Rewrite {
    sealed_cost: PassphraseCost,
    setting: Setting,
    value: u32,
}

/// The cost used to seal the blob that each case starts from.
fn heavy_cost() -> PassphraseCost {
    PassphraseCost::new()
        .with_memory_kib(HEAVY_MEMORY_KIB)
        .with_iterations(2)
        .with_lanes(1)
}

/// The published memory floor of `docs/FORMAT.md`, and the value below it. Written
/// as numbers, so the tests keep their meaning if a constant is changed.
const PUBLISHED_MEMORY_FLOOR_KIB: u32 = 19_456;

/// A slow-to-hash blob at the memory floor: many iterations make one run of
/// Argon2 take long enough to measure although the memory is the minimum.
fn many_iterations_cost() -> PassphraseCost {
    PassphraseCost::new()
        .with_memory_kib(PUBLISHED_MEMORY_FLOOR_KIB)
        .with_iterations(10)
        .with_lanes(1)
}

/// Every rewrite that takes a setting just outside what the format allows.
fn rewrites() -> Vec<(&'static str, Rewrite)> {
    vec![
        (
            "memory one below the floor",
            Rewrite {
                sealed_cost: many_iterations_cost(),
                setting: Setting::Memory,
                value: PUBLISHED_MEMORY_FLOOR_KIB - 1,
            },
        ),
        (
            "memory far below the floor",
            Rewrite {
                sealed_cost: many_iterations_cost(),
                setting: Setting::Memory,
                value: 8,
            },
        ),
        (
            "iterations one below the floor",
            Rewrite {
                sealed_cost: heavy_cost(),
                setting: Setting::Iterations,
                value: ARGON2_MIN_ITERATIONS - 1,
            },
        ),
        (
            "zero iterations",
            Rewrite {
                sealed_cost: heavy_cost(),
                setting: Setting::Iterations,
                value: 0,
            },
        ),
        (
            "zero lanes",
            Rewrite {
                sealed_cost: heavy_cost(),
                setting: Setting::Lanes,
                value: 0,
            },
        ),
        (
            "iterations one above the ceiling",
            Rewrite {
                sealed_cost: heavy_cost(),
                setting: Setting::Iterations,
                value: ARGON2_MAX_ITERATIONS + 1,
            },
        ),
        (
            "lanes one above the ceiling",
            Rewrite {
                sealed_cost: heavy_cost(),
                setting: Setting::Lanes,
                value: ARGON2_MAX_LANES + 1,
            },
        ),
        (
            "memory one above the ceiling",
            Rewrite {
                sealed_cost: heavy_cost(),
                setting: Setting::Memory,
                value: ARGON2_MAX_MEMORY_KIB + 1,
            },
        ),
    ]
}

/// Overwrite one big-endian 32-bit setting in the header of `blob`.
fn rewrite_setting(blob: &mut [u8], setting: Setting, value: u32) {
    let offset = setting.offset();
    blob[offset..offset + WORD_SIZE_BYTES].copy_from_slice(&value.to_be_bytes());
}

/// Seal a real blob at `rewrite.sealed_cost`, then rewrite one setting.
/// Returns the real blob and the rewritten one.
fn real_and_rewritten_blobs(rewrite: &Rewrite) -> (Vec<u8>, Vec<u8>) {
    let real =
        seal_with_passphrase_and_cost(PASSPHRASE, b"data", CONTEXT, rewrite.sealed_cost).unwrap();
    let mut rewritten = real.clone();
    rewrite_setting(&mut rewritten, rewrite.setting, rewrite.value);
    (real, rewritten)
}

/// How long opening `blob` with the wrong passphrase takes, and its error.
fn timed_failed_open(blob: &[u8]) -> (Duration, Error) {
    let started = Instant::now();
    let error =
        open_with_passphrase_and_policy(WRONG_PASSPHRASE, blob, CONTEXT, permissive_policy())
            .unwrap_err();
    (started.elapsed(), error)
}

#[test]
fn a_header_rewritten_outside_the_limits_does_not_parse() {
    // The parser runs before Argon2, so a header that does not parse can never
    // cost any Argon2 work. The real blob parses, which shows that the rewrite
    // is the only difference.
    for (name, rewrite) in rewrites() {
        let (real, rewritten) = real_and_rewritten_blobs(&rewrite);
        assert!(parse_blob(&real).is_ok(), "{name}: the real blob parses");
        assert!(
            parse_blob(&rewritten).is_err(),
            "{name}: the rewritten blob must not parse"
        );
    }
}

#[test]
fn a_header_rewritten_outside_the_limits_is_refused_before_argon2_runs() {
    for (name, rewrite) in rewrites() {
        let (real, rewritten) = real_and_rewritten_blobs(&rewrite);
        // How long it takes when Argon2 does run: the real blob with a wrong
        // passphrase hashes first and then fails authentication.
        let (hashing_time, hashing_error) = timed_failed_open(&real);
        let (refusal_time, refusal_error) = timed_failed_open(&rewritten);
        assert!(
            hashing_time > MINIMUM_HASHING_TIME,
            "{name}: Argon2 took only {hashing_time:?}, too short to compare"
        );
        assert!(
            refusal_time < hashing_time / REFUSAL_TIME_DIVISOR,
            "{name}: refused in {refusal_time:?}, but Argon2 takes {hashing_time:?}"
        );
        // The refusal looks exactly like any other failure to open.
        assert_eq!(refusal_error, Error::OperationFailed, "{name}");
        assert_eq!(refusal_error, hashing_error, "{name}");
        assert_eq!(refusal_error.to_string(), hashing_error.to_string());
        // Even the right passphrase does not help.
        assert_eq!(
            open_with_passphrase_and_policy(PASSPHRASE, &rewritten, CONTEXT, permissive_policy()),
            Err(Error::OperationFailed),
            "{name}"
        );
    }
}

#[test]
fn the_settings_at_the_limits_themselves_are_accepted() {
    // The control for the tests above: the floor itself is legal, so the
    // refusals come from crossing it, not from the setting being small.
    let floor = PassphraseCost::new()
        .with_memory_kib(ARGON2_MIN_MEMORY_KIB)
        .with_iterations(ARGON2_MIN_ITERATIONS)
        .with_lanes(ARGON2_MIN_LANES);
    let blob = seal_with_passphrase_and_cost(PASSPHRASE, b"data", CONTEXT, floor).unwrap();
    assert!(parse_blob(&blob).is_ok());
    assert_eq!(
        open_with_passphrase_and_policy(PASSPHRASE, &blob, CONTEXT, permissive_policy()).unwrap(),
        b"data"
    );
}
