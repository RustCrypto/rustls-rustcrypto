// Ported from graviola-bench/benches/rsa_gen.rs of graviola at 8e9010ad7c46
// (https://github.com/ctz/graviola), licensed Apache-2.0 OR ISC OR MIT-0.
//
// The group runs only when `NOISY_BENCHMARKS` is set at build time.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};

fn rsa_key_generation(c: &mut Criterion) {
    // All these are gated under `NOISY_BENCHMARKS` for the benefit of codspeed,
    // which runs each test once and expects deterministic results.  RSA key generation
    // certainly is not that.
    if option_env!("NOISY_BENCHMARKS").is_none() {
        return;
    }

    let mut group = c.benchmark_group("rsa2048-key-generation");
    group.throughput(Throughput::Elements(1));

    group.bench_function("aws-lc-rs", |b| {
        use aws_lc_rs::rsa;

        b.iter(|| {
            black_box(rsa::KeyPair::generate(rsa::KeySize::Rsa2048).unwrap());
        })
    });

    group.bench_function("graviola", |b| {
        use graviola::signing::rsa;

        b.iter(|| {
            black_box(rsa::SigningKey::generate(rsa::KeySize::Rsa2048).unwrap());
        })
    });

    group.bench_function("rustcrypto", |b| {
        use getrandom::{SysRng, rand_core::UnwrapErr};
        use rsa::PrivateKey;

        b.iter(|| {
            black_box(PrivateKey::new(&mut UnwrapErr(SysRng), 2048).unwrap());
        })
    });
}

criterion_group!(benches, rsa_key_generation);
criterion_main!(benches);
