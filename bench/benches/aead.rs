// Ported from graviola-bench/benches/{aes_gcm,chacha20poly1305,xchacha20poly1305}.rs
// of graviola at 8e9010ad7c46 (https://github.com/ctz/graviola),
// licensed Apache-2.0 OR ISC OR MIT-0.
//
// The `-open` groups, AES-192-GCM, AES-GCM-SIV and the agreement checks are added.

use aes_gcm::aead::{AeadInOut, KeyInit, Nonce, Tag};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

const NONCE: [u8; 12] = [0u8; 12];
const AAD: [u8; 32] = [0u8; 32];
const AES_SIZES: &[(usize, &str)] = &[(32, "32B"), (2048, "2KB"), (8192, "8KB"), (16384, "16KB")];
const CHACHA_SIZES: &[(usize, &str)] = &[(32, "32B"), (2048, "2KB"), (16384, "16KB")];

type CiphertextAndTag = (Vec<u8>, [u8; 16]);

fn seal_ring(key: &ring::aead::LessSafeKey, plain: &[u8]) -> CiphertextAndTag {
    let mut ct = plain.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            ring::aead::Nonce::assume_unique_for_key(NONCE),
            ring::aead::Aad::from(AAD),
            &mut ct,
        )
        .unwrap();
    (ct, tag.as_ref().try_into().unwrap())
}

fn unseal_ring(key: &ring::aead::LessSafeKey, sealed: &[u8]) -> Vec<u8> {
    let mut buf = sealed.to_vec();
    key.open_in_place(
        ring::aead::Nonce::assume_unique_for_key(NONCE),
        ring::aead::Aad::from(AAD),
        &mut buf,
    )
    .unwrap();
    buf
}

fn seal_aws(key: &aws_lc_rs::aead::LessSafeKey, plain: &[u8]) -> CiphertextAndTag {
    let mut ct = plain.to_vec();
    let tag = key
        .seal_in_place_separate_tag((&NONCE).into(), aws_lc_rs::aead::Aad::from(AAD), &mut ct)
        .unwrap();
    (ct, tag.as_ref().try_into().unwrap())
}

fn unseal_aws(key: &aws_lc_rs::aead::LessSafeKey, sealed: &[u8]) -> Vec<u8> {
    let mut buf = sealed.to_vec();
    key.open_in_place((&NONCE).into(), aws_lc_rs::aead::Aad::from(AAD), &mut buf)
        .unwrap();
    buf
}

fn seal_rc<C: AeadInOut>(key: &C, nonce: &Nonce<C>, plain: &[u8]) -> CiphertextAndTag {
    let mut ct = plain.to_vec();
    let tag = key
        .encrypt_inout_detached(nonce, &AAD, ct.as_mut_slice().into())
        .unwrap();
    (ct, tag.as_slice().try_into().unwrap())
}

fn unseal_rc<C: AeadInOut>(key: &C, nonce: &Nonce<C>, ct: &[u8], tag: &[u8; 16]) -> Vec<u8> {
    let mut buf = ct.to_vec();
    let tag = Tag::<C>::try_from(&tag[..]).unwrap();
    key.decrypt_inout_detached(nonce, &AAD, buf.as_mut_slice().into(), &tag)
        .unwrap();
    buf
}

// A box would add a pointer load to the measured path.
#[allow(clippy::large_enum_variant)]
enum Graviola {
    AesGcm(graviola::aead::AesGcm),
    ChaCha20Poly1305(graviola::aead::ChaCha20Poly1305),
}

impl Graviola {
    fn seal(&self, plain: &[u8]) -> CiphertextAndTag {
        let mut ct = plain.to_vec();
        let mut tag = [0u8; 16];
        match self {
            Self::AesGcm(key) => key.encrypt(&NONCE, &AAD, &mut ct, &mut tag),
            Self::ChaCha20Poly1305(key) => key.encrypt(&NONCE, &AAD, &mut ct, &mut tag),
        }
        (ct, tag)
    }

    fn unseal(&self, ct: &[u8], tag: &[u8; 16]) -> Vec<u8> {
        let mut buf = ct.to_vec();
        match self {
            Self::AesGcm(key) => key.decrypt(&NONCE, &AAD, &mut buf, tag).unwrap(),
            Self::ChaCha20Poly1305(key) => key.decrypt(&NONCE, &AAD, &mut buf, tag).unwrap(),
        }
        buf
    }
}

struct Group<'a> {
    name: &'a str,
    key: &'a [u8],
    sizes: &'a [(usize, &'a str)],
    ring: Option<&'static ring::aead::Algorithm>,
    aws: &'static aws_lc_rs::aead::Algorithm,
    graviola: Option<Graviola>,
}

fn bench<C: AeadInOut + KeyInit>(c: &mut Criterion, group: Group<'_>) {
    let ring = group.ring.map(|alg| {
        ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(alg, group.key).unwrap())
    });
    let aws = aws_lc_rs::aead::LessSafeKey::new(
        aws_lc_rs::aead::UnboundKey::new(group.aws, group.key).unwrap(),
    );
    let rc = C::new_from_slice(group.key).unwrap();
    let nonce = Nonce::<C>::try_from(&NONCE[..]).unwrap();
    let graviola = &group.graviola;

    let mut seal = c.benchmark_group(group.name);
    for &(size, size_name) in group.sizes {
        let input = vec![0u8; size];
        seal.throughput(Throughput::Bytes(size as u64));

        let expected = seal_rc(&rc, &nonce, &input);
        assert_eq!(seal_aws(&aws, &input), expected);
        if let Some(ring) = &ring {
            assert_eq!(seal_ring(ring, &input), expected);
        }
        if let Some(graviola) = graviola {
            assert_eq!(graviola.seal(&input), expected);
        }

        if let Some(ring) = &ring {
            seal.bench_with_input(BenchmarkId::new("ring", size_name), &input, |b, input| {
                b.iter(|| seal_ring(ring, input));
            });
        }
        seal.bench_with_input(
            BenchmarkId::new("aws-lc-rs", size_name),
            &input,
            |b, input| b.iter(|| seal_aws(&aws, input)),
        );
        seal.bench_with_input(
            BenchmarkId::new("rustcrypto", size_name),
            &input,
            |b, input| b.iter(|| seal_rc(&rc, &nonce, input)),
        );
        if let Some(graviola) = graviola {
            seal.bench_with_input(
                BenchmarkId::new("graviola", size_name),
                &input,
                |b, input| b.iter(|| graviola.seal(input)),
            );
        }
    }
    seal.finish();

    let mut unseal = c.benchmark_group(format!("{}-open", group.name));
    for &(size, size_name) in group.sizes {
        let input = vec![0u8; size];
        unseal.throughput(Throughput::Bytes(size as u64));

        let (ct, tag) = seal_rc(&rc, &nonce, &input);
        let sealed = [&ct[..], &tag[..]].concat();
        assert_eq!(unseal_aws(&aws, &sealed)[..size], input);
        assert_eq!(unseal_rc(&rc, &nonce, &ct, &tag), input);

        if let Some(ring) = &ring {
            assert_eq!(unseal_ring(ring, &sealed)[..size], input);
            unseal.bench_with_input(BenchmarkId::new("ring", size_name), &sealed, |b, sealed| {
                b.iter(|| unseal_ring(ring, sealed));
            });
        }
        unseal.bench_with_input(
            BenchmarkId::new("aws-lc-rs", size_name),
            &sealed,
            |b, sealed| b.iter(|| unseal_aws(&aws, sealed)),
        );
        unseal.bench_with_input(BenchmarkId::new("rustcrypto", size_name), &ct, |b, ct| {
            b.iter(|| unseal_rc(&rc, &nonce, ct, &tag));
        });
        if let Some(graviola) = graviola {
            assert_eq!(graviola.unseal(&ct, &tag), input);
            unseal.bench_with_input(BenchmarkId::new("graviola", size_name), &ct, |b, ct| {
                b.iter(|| graviola.unseal(ct, &tag));
            });
        }
    }
    unseal.finish();
}

fn aes_gcm(c: &mut Criterion) {
    bench::<aes_gcm::Aes128Gcm>(
        c,
        Group {
            name: "aes128-gcm",
            key: &[0u8; 16],
            sizes: AES_SIZES,
            ring: Some(&ring::aead::AES_128_GCM),
            aws: &aws_lc_rs::aead::AES_128_GCM,
            graviola: Some(Graviola::AesGcm(graviola::aead::AesGcm::new(&[0u8; 16]))),
        },
    );
    bench::<aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>>(
        c,
        Group {
            name: "aes192-gcm",
            key: &[0u8; 24],
            sizes: AES_SIZES,
            ring: None,
            aws: &aws_lc_rs::aead::AES_192_GCM,
            graviola: None,
        },
    );
    bench::<aes_gcm::Aes256Gcm>(
        c,
        Group {
            name: "aes256-gcm",
            key: &[0u8; 32],
            sizes: AES_SIZES,
            ring: Some(&ring::aead::AES_256_GCM),
            aws: &aws_lc_rs::aead::AES_256_GCM,
            graviola: Some(Graviola::AesGcm(graviola::aead::AesGcm::new(&[0u8; 32]))),
        },
    );
}

fn aes_gcm_siv(c: &mut Criterion) {
    bench::<aes_gcm_siv::Aes128GcmSiv>(
        c,
        Group {
            name: "aes128-gcm-siv",
            key: &[0u8; 16],
            sizes: AES_SIZES,
            ring: None,
            aws: &aws_lc_rs::aead::AES_128_GCM_SIV,
            graviola: None,
        },
    );
    bench::<aes_gcm_siv::Aes256GcmSiv>(
        c,
        Group {
            name: "aes256-gcm-siv",
            key: &[0u8; 32],
            sizes: AES_SIZES,
            ring: None,
            aws: &aws_lc_rs::aead::AES_256_GCM_SIV,
            graviola: None,
        },
    );
}

fn chacha20poly1305(c: &mut Criterion) {
    bench::<chacha20poly1305::ChaCha20Poly1305>(
        c,
        Group {
            name: "chacha20poly1305",
            key: &[0u8; 32],
            sizes: CHACHA_SIZES,
            ring: Some(&ring::aead::CHACHA20_POLY1305),
            aws: &aws_lc_rs::aead::CHACHA20_POLY1305,
            graviola: Some(Graviola::ChaCha20Poly1305(
                graviola::aead::ChaCha20Poly1305::new([0u8; 32]),
            )),
        },
    );
}

// aws-lc-rs and ring have no XChaCha20-Poly1305.
fn xchacha20poly1305(c: &mut Criterion) {
    let key = [0u8; 32];
    let nonce = [0u8; 24];
    let rc = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let graviola = graviola::aead::XChaCha20Poly1305::new(key);
    let seal_graviola = |plain: &[u8]| {
        let mut ct = plain.to_vec();
        let mut tag = [0u8; 16];
        graviola.encrypt(&nonce, &AAD, &mut ct, &mut tag);
        (ct, tag)
    };

    let mut group = c.benchmark_group("xchacha20poly1305");
    for &(size, size_name) in CHACHA_SIZES {
        let input = vec![0u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        assert_eq!(seal_rc(&rc, &nonce.into(), &input), seal_graviola(&input));

        group.bench_with_input(
            BenchmarkId::new("rustcrypto", size_name),
            &input,
            |b, input| b.iter(|| seal_rc(&rc, &nonce.into(), input)),
        );
        group.bench_with_input(
            BenchmarkId::new("graviola", size_name),
            &input,
            |b, input| b.iter(|| seal_graviola(input)),
        );
    }
}

criterion_group!(
    benches,
    aes_gcm,
    aes_gcm_siv,
    chacha20poly1305,
    xchacha20poly1305
);
criterion_main!(benches);
