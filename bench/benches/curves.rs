//! P-521 and secp256k1, the curves outside graviola's set, with the cases of the p256 bench.

use std::hint::black_box;

use aws_lc_rs::signature::KeyPair;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use p521::elliptic_curve::Generate;

const MESSAGE: &[u8] = b"\x31\x32\x33\x34\x30\x30";

fn p521_ecdh(c: &mut Criterion) {
    use aws_lc_rs::{agreement, error, rand};
    use p521::ecdh::EphemeralSecret;

    let rng = rand::SystemRandom::new();

    // The peer key is fixed for the run, as in the p256 bench.
    let peer = EphemeralSecret::generate().public_key().to_sec1_bytes();

    {
        let ours = EphemeralSecret::generate();
        let theirs = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P521, &rng).unwrap();
        let their_public =
            p521::PublicKey::from_sec1_bytes(theirs.compute_public_key().unwrap().as_ref())
                .unwrap();
        let expected = ours.diffie_hellman(&their_public);
        let our_public = agreement::UnparsedPublicKey::new(
            &agreement::ECDH_P521,
            ours.public_key().to_sec1_bytes(),
        );
        agreement::agree_ephemeral(theirs, our_public, error::Unspecified, |secret| {
            assert_eq!(secret, expected.raw_secret_bytes().as_slice());
            Ok(())
        })
        .unwrap();
    }

    let mut group = c.benchmark_group("p521-ecdh");
    group.throughput(Throughput::Elements(1));
    group.bench_function("aws-lc-rs", |b| {
        b.iter(|| {
            let our_private_key =
                agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P521, &rng).unwrap();
            black_box(our_private_key.compute_public_key().unwrap());

            let peer_public_key = agreement::UnparsedPublicKey::new(&agreement::ECDH_P521, &peer);

            agreement::agree_ephemeral(
                our_private_key,
                peer_public_key,
                error::Unspecified,
                |key_material| {
                    black_box(key_material);
                    Ok(())
                },
            )
            .unwrap();
        })
    });
    group.bench_function("rustcrypto", |b| {
        b.iter(|| {
            let our_private_key = EphemeralSecret::generate();
            black_box(our_private_key.public_key());

            let peer = p521::PublicKey::from_sec1_bytes(&peer).unwrap();
            let secret = our_private_key.diffie_hellman(&peer);
            black_box(secret);
        });
    });
    group.finish();

    let mut group = c.benchmark_group("p521-keygen");
    group.throughput(Throughput::Elements(1));
    group.bench_function("aws-lc-rs", |b| {
        b.iter(|| {
            let our_private_key =
                agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P521, &rng).unwrap();
            black_box(our_private_key.compute_public_key().unwrap());
        })
    });
    group.bench_function("rustcrypto", |b| {
        b.iter(|| {
            let our_private_key = EphemeralSecret::generate();
            black_box(our_private_key.public_key());
        });
    });
    group.finish();
}

macro_rules! ecdsa {
    ($bench:ident, $name:literal, $curve:ident, $aws:ident, $aws_signing:ident) => {
        fn $bench(c: &mut Criterion) {
            use aws_lc_rs::signature::{EcdsaKeyPair, UnparsedPublicKey, $aws, $aws_signing};
            use $curve::ecdsa::signature::{Signer, Verifier};
            use $curve::ecdsa::{Signature, SigningKey, VerifyingKey};

            let rng = aws_lc_rs::rand::SystemRandom::new();

            let rc_key = SigningKey::generate();
            let rc_public = rc_key.verifying_key().to_sec1_point(false);
            let rc_signature: Signature = rc_key.sign(MESSAGE);
            let rc_signature = rc_signature.to_bytes();

            let aws_key = EcdsaKeyPair::generate(&$aws_signing).unwrap();
            let aws_signature = aws_key.sign(&rng, MESSAGE).unwrap();

            // Each side verifies what the other signed.
            let aws_verifying_key = UnparsedPublicKey::new(&$aws, rc_public.as_bytes());
            aws_verifying_key.verify(MESSAGE, &rc_signature).unwrap();
            // k256 rejects a signature with a high s, and aws-lc-rs produces them.
            let aws_signature = Signature::from_slice(aws_signature.as_ref())
                .unwrap()
                .normalize_s();
            VerifyingKey::from_sec1_bytes(aws_key.public_key().as_ref())
                .unwrap()
                .verify(MESSAGE, &aws_signature)
                .unwrap();

            let mut group = c.benchmark_group(concat!($name, "-ecdsa-verify"));
            group.throughput(Throughput::Elements(1));
            group.bench_function("aws-lc-rs", |b| {
                b.iter(|| {
                    aws_verifying_key.verify(MESSAGE, &rc_signature).unwrap();
                })
            });
            group.bench_function("rustcrypto", |b| {
                let verifying_key = rc_key.verifying_key();

                b.iter(|| {
                    verifying_key
                        .verify(MESSAGE, &Signature::from_slice(&rc_signature).unwrap())
                        .unwrap();
                });
            });
            group.finish();

            let mut group = c.benchmark_group(concat!($name, "-ecdsa-sign"));
            group.throughput(Throughput::Elements(1));
            group.bench_function("aws-lc-rs", |b| {
                b.iter(|| {
                    black_box(aws_key.sign(&rng, MESSAGE).unwrap());
                })
            });
            group.bench_function("rustcrypto", |b| {
                b.iter(|| {
                    let _sig: Signature = rc_key.sign(MESSAGE);
                    black_box(_sig);
                });
            });
            group.finish();
        }
    };
}

ecdsa!(
    p521_ecdsa,
    "p521",
    p521,
    ECDSA_P521_SHA512_FIXED,
    ECDSA_P521_SHA512_FIXED_SIGNING
);
// aws-lc-rs has no secp256k1 key agreement, so the curve has no ECDH group.
ecdsa!(
    secp256k1_ecdsa,
    "secp256k1",
    k256,
    ECDSA_P256K1_SHA256_FIXED,
    ECDSA_P256K1_SHA256_FIXED_SIGNING
);

criterion_group!(benches, p521_ecdh, p521_ecdsa, secp256k1_ecdsa);
criterion_main!(benches);
