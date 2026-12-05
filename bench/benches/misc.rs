//! PBKDF2, CMAC and AES key wrap, outside the TLS provider's needs.

use std::num::NonZeroU32;

use aes_kw::KeyInit;
use aws_lc_rs::key_wrap::KeyWrap;
use cmac::Mac;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

const KEY: [u8; 32] = [0x42; 32];

fn pbkdf2(c: &mut Criterion) {
    const ITERATIONS: u32 = 10_000;
    let iterations = NonZeroU32::new(ITERATIONS).unwrap();
    let password = b"correct horse battery staple";
    let salt = [0x5a; 16];

    let derive_ring = || {
        let mut out = [0u8; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            password,
            &mut out,
        );
        out
    };
    let derive_aws = || {
        let mut out = [0u8; 32];
        aws_lc_rs::pbkdf2::derive(
            aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            password,
            &mut out,
        );
        out
    };
    let derive_rc = || pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(password, &salt, ITERATIONS);
    assert_eq!(derive_ring(), derive_rc());
    assert_eq!(derive_aws(), derive_rc());

    let mut group = c.benchmark_group("pbkdf2-hmac-sha256-10000");
    group.throughput(Throughput::Elements(1));
    group.bench_function("ring", |b| b.iter(derive_ring));
    group.bench_function("aws-lc-rs", |b| b.iter(derive_aws));
    group.bench_function("rustcrypto", |b| b.iter(derive_rc));
}

fn cmac_aes128(c: &mut Criterion) {
    let input = [0u8; 2048];
    let aws_key = aws_lc_rs::cmac::Key::new(aws_lc_rs::cmac::AES_128, &KEY[..16]).unwrap();
    let mac_aws = || aws_lc_rs::cmac::sign(&aws_key, &input).unwrap();
    let mac_rc = || {
        let mut ctx = cmac::Cmac::<aes::Aes128>::new_from_slice(&KEY[..16]).unwrap();
        ctx.update(&input);
        ctx.finalize().into_bytes()
    };
    assert_eq!(mac_aws().as_ref(), mac_rc().as_slice());

    let mut group = c.benchmark_group("cmac-aes128");
    group.throughput(Throughput::Bytes(input.len() as u64));
    group.bench_function(BenchmarkId::new("aws-lc-rs", "2KB"), |b| b.iter(mac_aws));
    group.bench_function(BenchmarkId::new("rustcrypto", "2KB"), |b| b.iter(mac_rc));
}

fn aes256_key_wrap(c: &mut Criterion) {
    let wrapped_key = [0x17; 32];
    // An aws-lc-rs key is consumed by one wrap, so both sides set the key up per operation.
    let wrap_aws = || {
        let kek = aws_lc_rs::key_wrap::AesKek::new(&aws_lc_rs::key_wrap::AES_256, &KEY).unwrap();
        let mut out = [0u8; 40];
        kek.wrap(&wrapped_key, &mut out).unwrap();
        out
    };
    let wrap_rc = || {
        let kek = aes_kw::KwAes256::new(&KEY.into());
        let mut out = [0u8; 40];
        kek.wrap_key(&wrapped_key, &mut out).unwrap();
        out
    };
    assert_eq!(wrap_aws(), wrap_rc());

    let mut group = c.benchmark_group("aes256-key-wrap");
    group.throughput(Throughput::Elements(1));
    group.bench_function("aws-lc-rs", |b| b.iter(wrap_aws));
    group.bench_function("rustcrypto", |b| b.iter(wrap_rc));
}

criterion_group!(benches, pbkdf2, cmac_aes128, aes256_key_wrap);
criterion_main!(benches);
