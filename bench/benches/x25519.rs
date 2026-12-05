// Ported from graviola-bench/benches/x25519.rs of graviola at 8e9010ad7c46
// (https://github.com/ctz/graviola), licensed Apache-2.0 OR ISC OR MIT-0.
//
// The OpenSSL cases are removed and the agreement checks are added.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};

const PUBLIC_KEY: &[u8; 32] = b"\xe6\xdb\x68\x67\x58\x30\x30\xdb\x35\x94\xc1\xa4\x24\xb1\x5f\x7c\x72\x66\x24\xec\x26\xb3\x35\x3b\x10\xa9\x03\xa6\xd0\xab\x1c\x4c";

// Checks that every implementation derives the secret x25519-dalek derives.
fn check() {
    let ours = x25519_dalek::StaticSecret::random();
    let our_public = x25519_dalek::PublicKey::from(&ours).to_bytes();
    let agree = |peer: &[u8]| {
        let peer: [u8; 32] = peer.try_into().unwrap();
        ours.diffie_hellman(&peer.into()).to_bytes()
    };

    {
        use ring::{agreement, rand};
        let theirs = agreement::EphemeralPrivateKey::generate(
            &agreement::X25519,
            &rand::SystemRandom::new(),
        )
        .unwrap();
        let expected = agree(theirs.compute_public_key().unwrap().as_ref());
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &our_public);
        agreement::agree_ephemeral(theirs, &peer, |secret| assert_eq!(secret, expected)).unwrap();
    }
    {
        use aws_lc_rs::{agreement, error, rand};
        let theirs = agreement::EphemeralPrivateKey::generate(
            &agreement::X25519,
            &rand::SystemRandom::new(),
        )
        .unwrap();
        let expected = agree(theirs.compute_public_key().unwrap().as_ref());
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &our_public);
        agreement::agree_ephemeral(theirs, peer, error::Unspecified, |secret| {
            assert_eq!(secret, expected);
            Ok(())
        })
        .unwrap();
    }
    {
        use graviola::key_agreement::x25519;
        let theirs = x25519::PrivateKey::new_random().unwrap();
        let expected = agree(&theirs.public_key().as_bytes());
        let peer = x25519::PublicKey::from_array(&our_public);
        assert_eq!(theirs.diffie_hellman(&peer).unwrap().as_bytes(), expected);
    }
}

fn x25519(c: &mut Criterion) {
    check();

    let mut group = c.benchmark_group("x25519-ecdh");
    group.throughput(Throughput::Elements(1));

    group.bench_function("ring", |b| {
        use ring::{agreement, rand};
        let rng = rand::SystemRandom::new();

        b.iter(|| {
            let our_private_key =
                agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
            black_box(our_private_key.compute_public_key().unwrap());

            let peer_public_key = agreement::UnparsedPublicKey::new(&agreement::X25519, PUBLIC_KEY);

            agreement::agree_ephemeral(our_private_key, &peer_public_key, |key_material| {
                black_box(key_material);
            })
            .unwrap();
        })
    });

    group.bench_function("aws-lc-rs", |b| {
        use aws_lc_rs::{agreement, error, rand};
        let rng = rand::SystemRandom::new();

        b.iter(|| {
            let our_private_key =
                agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
            black_box(our_private_key.compute_public_key().unwrap());

            let peer_public_key = agreement::UnparsedPublicKey::new(&agreement::X25519, PUBLIC_KEY);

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

    group.bench_function("dalek", |b| {
        b.iter(|| {
            let our_priv = x25519_dalek::EphemeralSecret::random();
            let our_pub: x25519_dalek::PublicKey = (&our_priv).into();
            black_box(our_pub);

            let their_pub = x25519_dalek::PublicKey::from(*PUBLIC_KEY);

            let shared_secret = our_priv.diffie_hellman(&their_pub);
            black_box(shared_secret.as_bytes());
        });
    });

    group.bench_function("graviola", |b| {
        b.iter(|| {
            let our_private_key =
                graviola::key_agreement::x25519::PrivateKey::new_random().unwrap();
            let our_public_key = our_private_key.public_key();
            black_box(our_public_key);

            let peer = graviola::key_agreement::x25519::PublicKey::from_array(PUBLIC_KEY);
            let secret = our_private_key.diffie_hellman(&peer).unwrap();
            black_box(secret);
        })
    });
}

criterion_group!(benches, x25519);
criterion_main!(benches);
