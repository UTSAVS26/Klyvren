// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Many threads sealing and opening at the same time.
//!
//! Programs use the library from several threads. These tests show that
//! sharing a key between threads works, that every blob opens, and that no
//! two seals ever share a nonce, even when they run at the same moment.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashSet;
use std::sync::Arc;
use std::thread;

use klyvren_core::{
    Key, PassphraseCost, open_with_key, open_with_passphrase, seal_with_key,
    seal_with_passphrase_and_cost,
};
use klyvren_format::parse_blob;

const THREAD_COUNT: usize = 8;
const SEALS_PER_THREAD: usize = 200;
const PASSPHRASE_SEALS_PER_THREAD: usize = 2;

/// The cheapest settings the format accepts, to keep the test fast.
const CHEAPEST_COST: PassphraseCost = PassphraseCost::new()
    .with_memory_kib(19_456)
    .with_iterations(2)
    .with_lanes(1);

#[test]
fn many_threads_seal_and_open_with_one_shared_key() {
    let key = Arc::new(Key::from_bytes([5; 32]));
    let workers: Vec<_> = (0..THREAD_COUNT)
        .map(|worker| {
            let key = Arc::clone(&key);
            thread::spawn(move || {
                let mut nonces = Vec::new();
                for round in 0..SEALS_PER_THREAD {
                    let message = format!("worker {worker} round {round}").into_bytes();
                    let context = format!("context {worker}").into_bytes();
                    let blob = seal_with_key(&key, &message, &context).unwrap();
                    assert_eq!(open_with_key(&key, &blob, &context).unwrap(), message);
                    nonces.push(parse_blob(&blob).unwrap().nonce);
                }
                nonces
            })
        })
        .collect();
    let mut seen = HashSet::new();
    for worker in workers {
        for nonce in worker.join().unwrap() {
            assert!(seen.insert(nonce), "two seals used the same nonce");
        }
    }
    assert_eq!(seen.len(), THREAD_COUNT * SEALS_PER_THREAD);
}

#[test]
fn many_threads_seal_and_open_with_a_passphrase() {
    let workers: Vec<_> = (0..THREAD_COUNT)
        .map(|worker| {
            thread::spawn(move || {
                let passphrase = format!("passphrase {worker}").into_bytes();
                let mut nonces = Vec::new();
                for round in 0..PASSPHRASE_SEALS_PER_THREAD {
                    let message = format!("worker {worker} round {round}").into_bytes();
                    let blob = seal_with_passphrase_and_cost(
                        &passphrase,
                        &message,
                        b"threads",
                        CHEAPEST_COST,
                    )
                    .unwrap();
                    assert_eq!(
                        open_with_passphrase(&passphrase, &blob, b"threads").unwrap(),
                        message
                    );
                    nonces.push(parse_blob(&blob).unwrap().nonce);
                }
                nonces
            })
        })
        .collect();
    let mut seen = HashSet::new();
    for worker in workers {
        for nonce in worker.join().unwrap() {
            assert!(seen.insert(nonce), "two seals used the same nonce");
        }
    }
    assert_eq!(seen.len(), THREAD_COUNT * PASSPHRASE_SEALS_PER_THREAD);
}

#[test]
fn threads_opening_the_same_blob_all_get_the_same_answer() {
    let key = Arc::new(Key::from_bytes([6; 32]));
    let blob = Arc::new(seal_with_key(&key, b"shared blob", b"shared").unwrap());
    let workers: Vec<_> = (0..THREAD_COUNT)
        .map(|_| {
            let key = Arc::clone(&key);
            let blob = Arc::clone(&blob);
            thread::spawn(move || {
                for _ in 0..SEALS_PER_THREAD {
                    assert_eq!(
                        open_with_key(&key, &blob, b"shared").unwrap(),
                        b"shared blob"
                    );
                    assert!(open_with_key(&key, &blob, b"other").is_err());
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}
