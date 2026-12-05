// Ported from graviola-bench/benches/rsa_priv.rs of graviola at 8e9010ad7c46
// (https://github.com/ctz/graviola), licensed Apache-2.0 OR ISC OR MIT-0.
//
// The PSS group and the agreement checks are added.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use getrandom::{SysRng, rand_core::UnwrapErr};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Signer, Verifier};

const PRIVATE_KEY: &[u8] = include_bytes!("../testdata/rsa2048.der");
const MESSAGE: &[u8] = &[0u8; 20];

fn rsa2048_pkcs1_sha256_sign(c: &mut Criterion) {
    let mut group = c.benchmark_group("rsa2048-pkcs1-sha256-sign");
    group.throughput(Throughput::Elements(1));

    // PKCS#1 v1.5 signatures are deterministic, so all implementations return this one.
    let key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(
        rsa::PrivateKey::from_pkcs1_der(PRIVATE_KEY).unwrap(),
    );
    let expected = key.sign(MESSAGE).to_vec();

    group.bench_function("ring", |b| {
        use ring::{rand, rsa, signature};

        let key = rsa::KeyPair::from_der(PRIVATE_KEY).unwrap();
        let rng = rand::SystemRandom::new();
        let mut signature = [0u8; 256];
        key.sign(&signature::RSA_PKCS1_SHA256, &rng, MESSAGE, &mut signature)
            .unwrap();
        assert_eq!(signature[..], expected);

        b.iter(|| {
            let mut signature = [0u8; 256];
            black_box(key.sign(&signature::RSA_PKCS1_SHA256, &rng, MESSAGE, &mut signature))
                .unwrap();
        })
    });

    group.bench_function("aws-lc-rs", |b| {
        use aws_lc_rs::{rand, rsa, signature};

        let key = rsa::KeyPair::from_der(PRIVATE_KEY).unwrap();
        let rng = rand::SystemRandom::new();
        let mut signature = [0u8; 256];
        key.sign(&signature::RSA_PKCS1_SHA256, &rng, MESSAGE, &mut signature)
            .unwrap();
        assert_eq!(signature[..], expected);

        b.iter(|| {
            let mut signature = [0u8; 256];
            black_box(key.sign(&signature::RSA_PKCS1_SHA256, &rng, MESSAGE, &mut signature))
                .unwrap();
        })
    });

    group.bench_function("rustcrypto", |b| {
        b.iter(|| {
            black_box(key.sign(MESSAGE));
        });
    });

    group.bench_function("graviola", |b| {
        let key = graviola::signing::rsa::SigningKey::from_pkcs1_der(PRIVATE_KEY).unwrap();
        assert_eq!(
            key.sign_pkcs1_sha256(&mut [0u8; 256], MESSAGE).unwrap(),
            expected
        );

        b.iter(|| {
            black_box(key.sign_pkcs1_sha256(&mut [0u8; 256], MESSAGE).unwrap());
        })
    });
}

fn rsa2048_pss_sha256_sign(c: &mut Criterion) {
    let mut group = c.benchmark_group("rsa2048-pss-sha256-sign");
    group.throughput(Throughput::Elements(1));

    let private_key = rsa::PrivateKey::from_pkcs1_der(PRIVATE_KEY).unwrap();
    let verifying_key = rsa::pss::VerifyingKey::<sha2::Sha256>::new(private_key.to_public_key());
    let verify_rc = |signature: &[u8]| {
        let signature = rsa::pss::Signature::try_from(signature).unwrap();
        verifying_key.verify(MESSAGE, &signature).unwrap();
    };

    group.bench_function("ring", |b| {
        use ring::{rand, rsa, signature};

        let key = rsa::KeyPair::from_der(PRIVATE_KEY).unwrap();
        let rng = rand::SystemRandom::new();
        let mut signature = [0u8; 256];
        key.sign(&signature::RSA_PSS_SHA256, &rng, MESSAGE, &mut signature)
            .unwrap();
        verify_rc(&signature);

        b.iter(|| {
            let mut signature = [0u8; 256];
            black_box(key.sign(&signature::RSA_PSS_SHA256, &rng, MESSAGE, &mut signature)).unwrap();
        })
    });

    group.bench_function("aws-lc-rs", |b| {
        use aws_lc_rs::{rand, rsa, signature};

        let key = rsa::KeyPair::from_der(PRIVATE_KEY).unwrap();
        let rng = rand::SystemRandom::new();
        let mut signature = [0u8; 256];
        key.sign(&signature::RSA_PSS_SHA256, &rng, MESSAGE, &mut signature)
            .unwrap();
        verify_rc(&signature);

        b.iter(|| {
            let mut signature = [0u8; 256];
            black_box(key.sign(&signature::RSA_PSS_SHA256, &rng, MESSAGE, &mut signature)).unwrap();
        })
    });

    group.bench_function("rustcrypto", |b| {
        let key = rsa::pss::SigningKey::<sha2::Sha256>::new(private_key.clone());
        let signature = key.sign_with_rng(&mut UnwrapErr(SysRng), MESSAGE);
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::RSA_PSS_2048_8192_SHA256,
            aws_lc_rs::signature::KeyPair::public_key(
                &aws_lc_rs::rsa::KeyPair::from_der(PRIVATE_KEY).unwrap(),
            ),
        )
        .verify(MESSAGE, &signature.to_bytes())
        .unwrap();

        b.iter(|| {
            black_box(key.sign_with_rng(&mut UnwrapErr(SysRng), MESSAGE));
        });
    });

    group.bench_function("graviola", |b| {
        let key = graviola::signing::rsa::SigningKey::from_pkcs1_der(PRIVATE_KEY).unwrap();
        verify_rc(key.sign_pss_sha256(&mut [0u8; 256], MESSAGE).unwrap());

        b.iter(|| {
            black_box(key.sign_pss_sha256(&mut [0u8; 256], MESSAGE).unwrap());
        })
    });
}

criterion_group!(benches, rsa2048_pkcs1_sha256_sign, rsa2048_pss_sha256_sign);
criterion_main!(benches);
