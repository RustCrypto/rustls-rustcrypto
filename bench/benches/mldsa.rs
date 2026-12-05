//! ML-DSA key generation, signing and verification.
//!
//! Signing is the randomized variant with an empty context on both sides.
//! Verification decodes the public key and the signature on every iteration,
//! as a TLS peer does.

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
    UnparsedPublicKey,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use getrandom::{SysRng, rand_core::UnwrapErr};
use ml_dsa::signature::{Keypair, Verifier};
use ml_dsa::{EncodedVerifyingKey, Generate, MlDsaParams, Signature, SigningKey, VerifyingKey};

// A TLS 1.3 CertificateVerify input with a SHA-256 transcript hash has 130 bytes.
const MESSAGE: [u8; 130] = [0x20; 130];

fn verify_rc<P: MlDsaParams>(public_key: &[u8], signature: &[u8]) {
    let public_key = EncodedVerifyingKey::<P>::try_from(public_key).unwrap();
    let signature = Signature::<P>::try_from(signature).unwrap();
    VerifyingKey::<P>::decode(&public_key)
        .verify(&MESSAGE, &signature)
        .unwrap();
}

fn bench<P: MlDsaParams>(
    c: &mut Criterion,
    name: &str,
    aws_signing: &'static PqdsaSigningAlgorithm,
    aws_verification: &'static PqdsaVerificationAlgorithm,
) {
    let rc_key = SigningKey::<P>::generate();
    let rc_public = rc_key.verifying_key().encode();
    let sign_rc = || {
        rc_key
            .expanded_key()
            .sign_randomized(&MESSAGE, &[], &mut UnwrapErr(SysRng))
            .unwrap()
    };
    let rc_signature = sign_rc().encode();

    let aws_key = PqdsaKeyPair::generate(aws_signing).unwrap();
    let sign_aws = || {
        let mut signature = vec![0u8; aws_signing.signature_len()];
        aws_key.sign(&MESSAGE, &mut signature).unwrap();
        signature
    };
    let verify_aws = |public_key: &[u8], signature: &[u8]| {
        UnparsedPublicKey::new(aws_verification, public_key)
            .verify(&MESSAGE, signature)
            .unwrap();
    };

    // Each side verifies what the other signed.
    verify_aws(&rc_public, &rc_signature);
    verify_rc::<P>(aws_key.public_key().as_ref(), &sign_aws());

    let mut group = c.benchmark_group(format!("{name}-keygen"));
    group.throughput(Throughput::Elements(1));
    group.bench_function("aws-lc-rs", |b| {
        b.iter(|| PqdsaKeyPair::generate(aws_signing).unwrap())
    });
    group.bench_function("rustcrypto", |b| {
        b.iter(|| {
            let key = SigningKey::<P>::generate();
            let public_key = key.verifying_key().encode();
            (key, public_key)
        })
    });
    group.finish();

    let mut group = c.benchmark_group(format!("{name}-sign"));
    group.throughput(Throughput::Elements(1));
    group.bench_function("aws-lc-rs", |b| b.iter(sign_aws));
    group.bench_function("rustcrypto", |b| b.iter(|| sign_rc().encode()));
    group.finish();

    let mut group = c.benchmark_group(format!("{name}-verify"));
    group.throughput(Throughput::Elements(1));
    group.bench_function("aws-lc-rs", |b| {
        b.iter(|| verify_aws(&rc_public, &rc_signature))
    });
    group.bench_function("rustcrypto", |b| {
        b.iter(|| verify_rc::<P>(&rc_public, &rc_signature))
    });
    group.finish();
}

fn mldsa44(c: &mut Criterion) {
    bench::<ml_dsa::MlDsa44>(c, "mldsa44", &ML_DSA_44_SIGNING, &ML_DSA_44);
}

fn mldsa65(c: &mut Criterion) {
    bench::<ml_dsa::MlDsa65>(c, "mldsa65", &ML_DSA_65_SIGNING, &ML_DSA_65);
}

fn mldsa87(c: &mut Criterion) {
    bench::<ml_dsa::MlDsa87>(c, "mldsa87", &ML_DSA_87_SIGNING, &ML_DSA_87);
}

criterion_group!(benches, mldsa44, mldsa65, mldsa87);
criterion_main!(benches);
