// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Speed measurements, so claims about cost can be checked.
//!
//! Run with `cargo bench -p klyvren-core`. The passphrase numbers show what
//! one guess costs an attacker (and one open costs you) at each setting.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use klyvren_core::{
    Key, OpenPolicy, PassphraseCost, open_with_key, open_with_passphrase_and_policy, seal_with_key,
    seal_with_passphrase_and_cost, sha256,
};

/// Plaintext size used for the key-mode and hashing measurements (1 MiB).
const PAYLOAD_SIZE_BYTES: usize = 1 << 20;

fn bench_key_mode(c: &mut Criterion) {
    let key = Key::from_bytes([1; 32]);
    let payload = vec![0xAB; PAYLOAD_SIZE_BYTES];
    let blob = seal_with_key(&key, &payload, b"bench").unwrap();
    let mut group = c.benchmark_group("key mode, 1 MiB");
    group.throughput(Throughput::Bytes(PAYLOAD_SIZE_BYTES as u64));
    group.bench_function("seal", |b| {
        b.iter(|| seal_with_key(&key, black_box(&payload), b"bench").unwrap());
    });
    group.bench_function("open", |b| {
        b.iter(|| open_with_key(&key, black_box(&blob), b"bench").unwrap());
    });
    group.bench_function("sha256", |b| b.iter(|| sha256(black_box(&payload))));
    group.finish();
}

fn bench_passphrase_mode(c: &mut Criterion) {
    let settings = [
        ("minimum (19 MiB, 2 passes)", 19_456, 2),
        ("default (64 MiB, 3 passes)", 65_536, 3),
        ("heavy (256 MiB, 3 passes)", 262_144, 3),
    ];
    let mut group = c.benchmark_group("passphrase mode");
    group.sample_size(10);
    for (name, memory_kib, iterations) in settings {
        let cost = PassphraseCost::new()
            .with_memory_kib(memory_kib)
            .with_iterations(iterations)
            .with_lanes(1);
        group.bench_function(format!("seal, {name}"), |b| {
            b.iter(|| seal_with_passphrase_and_cost(b"pw", b"x", b"", cost).unwrap());
        });
        let blob = seal_with_passphrase_and_cost(b"pw", b"x", b"", cost).unwrap();
        group.bench_function(format!("open, {name}"), |b| {
            b.iter_batched(
                || blob.clone(),
                |blob| {
                    open_with_passphrase_and_policy(b"pw", &blob, b"", OpenPolicy::default())
                        .unwrap()
                },
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_key_mode, bench_passphrase_mode);
criterion_main!(benches);
