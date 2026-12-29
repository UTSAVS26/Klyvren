// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Opening hostile blobs through the public API: every failure is the same
//! single error, nothing panics, and a blob that breaks the open policy is
//! indistinguishable from a wrong key.
//!
//! These tests check claims C2, C5 and C7 of `docs/THREAT_MODEL.md`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use klyvren_core::{
    Error, Key, OpenPolicy, PassphraseCost, open_with_key, open_with_passphrase,
    open_with_passphrase_and_policy, seal_with_key, seal_with_passphrase_and_cost,
};
use klyvren_format::constants::ARGON2_MIN_MEMORY_KIB;

const PASSPHRASE: &[u8] = b"correct horse battery staple";
const CONTEXT: &[u8] = b"adversarial tests";

/// The cheapest settings the format accepts, to keep the tests fast.
const CHEAPEST_COST: PassphraseCost = PassphraseCost {
    memory_kib: ARGON2_MIN_MEMORY_KIB,
    iterations: 2,
    lanes: 1,
};

fn test_key() -> Key {
    Key::from_bytes([9; 32])
}

#[test]
fn key_blob_cut_short_is_refused() {
    let blob = seal_with_key(&test_key(), b"secret data", CONTEXT).unwrap();
    for length in 0..blob.len() {
        assert_eq!(
            open_with_key(&test_key(), &blob[..length], CONTEXT),
            Err(Error::OperationFailed),
            "cut short to {length} bytes"
        );
    }
}

#[test]
fn passphrase_blob_cut_short_is_refused() {
    // An empty plaintext keeps the blob short, so only the longest cut-short blob
    // that still parses has to run Argon2.
    let blob = seal_with_passphrase_and_cost(PASSPHRASE, b"", CONTEXT, CHEAPEST_COST).unwrap();
    for length in 0..blob.len() {
        assert_eq!(
            open_with_passphrase(PASSPHRASE, &blob[..length], CONTEXT),
            Err(Error::OperationFailed),
            "cut short to {length} bytes"
        );
    }
    assert!(open_with_passphrase(PASSPHRASE, &blob, CONTEXT).is_ok());
}

#[test]
fn blob_of_the_other_mode_is_refused() {
    let key_blob = seal_with_key(&test_key(), b"data", CONTEXT).unwrap();
    let passphrase_blob =
        seal_with_passphrase_and_cost(PASSPHRASE, b"data", CONTEXT, CHEAPEST_COST).unwrap();
    assert_eq!(
        open_with_passphrase(PASSPHRASE, &key_blob, CONTEXT),
        Err(Error::OperationFailed)
    );
    assert_eq!(
        open_with_key(&test_key(), &passphrase_blob, CONTEXT),
        Err(Error::OperationFailed)
    );
}

#[test]
fn blob_over_the_open_limit_fails_like_a_wrong_passphrase() {
    let blob = seal_with_passphrase_and_cost(
        PASSPHRASE,
        b"data",
        CONTEXT,
        PassphraseCost {
            iterations: 4,
            ..CHEAPEST_COST
        },
    )
    .unwrap();
    let strict_policy = OpenPolicy {
        max_iterations: 3,
        ..OpenPolicy::default()
    };
    let refused_by_policy =
        open_with_passphrase_and_policy(PASSPHRASE, &blob, CONTEXT, strict_policy).unwrap_err();
    let wrong_passphrase = open_with_passphrase(b"wrong passphrase", &blob, CONTEXT).unwrap_err();
    assert_eq!(refused_by_policy, wrong_passphrase);
    assert_eq!(refused_by_policy.to_string(), wrong_passphrase.to_string());
    // And the same blob does open when the policy allows it.
    assert!(open_with_passphrase(PASSPHRASE, &blob, CONTEXT).is_ok());
}

#[test]
fn each_open_limit_is_enforced() {
    let blob = seal_with_passphrase_and_cost(
        PASSPHRASE,
        b"data",
        CONTEXT,
        PassphraseCost {
            memory_kib: ARGON2_MIN_MEMORY_KIB,
            iterations: 3,
            lanes: 2,
        },
    )
    .unwrap();
    let default_policy = OpenPolicy::default();
    for strict_policy in [
        OpenPolicy {
            max_memory_kib: ARGON2_MIN_MEMORY_KIB - 1,
            ..default_policy
        },
        OpenPolicy {
            max_iterations: 2,
            ..default_policy
        },
        OpenPolicy {
            max_lanes: 1,
            ..default_policy
        },
    ] {
        assert_eq!(
            open_with_passphrase_and_policy(PASSPHRASE, &blob, CONTEXT, strict_policy),
            Err(Error::OperationFailed)
        );
    }
    let exact_policy = OpenPolicy {
        max_memory_kib: ARGON2_MIN_MEMORY_KIB,
        max_iterations: 3,
        max_lanes: 2,
    };
    assert!(open_with_passphrase_and_policy(PASSPHRASE, &blob, CONTEXT, exact_policy).is_ok());
}

#[test]
fn sealing_with_settings_not_allowed_is_refused() {
    let memory_less_than_allowed = PassphraseCost {
        memory_kib: ARGON2_MIN_MEMORY_KIB - 1,
        ..CHEAPEST_COST
    };
    assert_eq!(
        seal_with_passphrase_and_cost(PASSPHRASE, b"data", CONTEXT, memory_less_than_allowed),
        Err(Error::InvalidArgument)
    );
}
