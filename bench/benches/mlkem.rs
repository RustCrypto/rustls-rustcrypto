// Ported from graviola-bench/benches/mlkem768.rs of graviola at 8e9010ad7c46
// (https://github.com/ctz/graviola), licensed Apache-2.0 OR ISC OR MIT-0.
//
// The OpenSSL cases are removed. ML-KEM-512, ML-KEM-1024 and the agreement
// checks are added.

use std::hint::black_box;

use aws_lc_rs::kem;
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, Throughput, criterion_group, criterion_main};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};

#[derive(Clone, Copy)]
enum Op {
    // client first operation
    Keygen,
    // server operation
    Encaps,
    // client second operation
    Decaps,
    // keygen, encaps-encode, encaps-decode, encaps, decaps
    Combined,
}

macro_rules! mlkem {
    ($bench:ident, $name:literal, $kem:ty, $encaps_key:ty, $aws:expr, $others:expr) => {
        fn $bench(c: &mut Criterion) {
            let others: Option<fn(&mut BenchmarkGroup<'_, WallTime>, Op)> = $others;

            // Each side decapsulates what the other encapsulated.
            {
                let (decaps, encaps) = <$kem>::generate_keypair();
                let aws_encaps =
                    kem::EncapsulationKey::new(&$aws, encaps.to_bytes().as_slice()).unwrap();
                let (ciphertext, secret) = aws_encaps.encapsulate().unwrap();
                assert_eq!(
                    decaps.decapsulate_slice(ciphertext.as_ref()).unwrap()[..],
                    *secret.as_ref()
                );

                let aws_decaps = kem::DecapsulationKey::generate(&$aws).unwrap();
                let encaps_bytes = aws_decaps.encapsulation_key().unwrap().key_bytes().unwrap();
                let encaps = <$encaps_key>::new_from_slice(encaps_bytes.as_ref()).unwrap();
                let (ciphertext, secret) = encaps.encapsulate();
                assert_eq!(
                    aws_decaps
                        .decapsulate(ciphertext.as_slice().into())
                        .unwrap()
                        .as_ref(),
                    &secret[..]
                );
            }

            let mut group = c.benchmark_group(concat!($name, "-keygen"));
            group.throughput(Throughput::Elements(1));
            group.bench_function("aws-lc-rs", |b| {
                b.iter(|| {
                    let decaps = kem::DecapsulationKey::generate(&$aws).unwrap();
                    black_box(decaps.encapsulation_key().unwrap())
                })
            });
            group.bench_function("rustcrypto", |b| {
                b.iter(|| {
                    black_box(<$kem>::generate_keypair());
                });
            });
            if let Some(others) = others {
                others(&mut group, Op::Keygen);
            }
            group.finish();

            let mut group = c.benchmark_group(concat!($name, "-encaps"));
            group.throughput(Throughput::Elements(1));
            group.bench_function("aws-lc-rs", |b| {
                let decaps = kem::DecapsulationKey::generate(&$aws).unwrap();
                let encaps_bytes = decaps
                    .encapsulation_key()
                    .unwrap()
                    .key_bytes()
                    .unwrap()
                    .as_ref()
                    .to_vec();

                b.iter(|| {
                    let encaps = kem::EncapsulationKey::new(&$aws, &encaps_bytes).unwrap();
                    black_box(encaps.encapsulate().unwrap());
                })
            });
            group.bench_function("rustcrypto", |b| {
                let (_decaps, encaps) = <$kem>::generate_keypair();
                let encaps_bytes = encaps.to_bytes();

                b.iter(|| {
                    let encaps = <$encaps_key>::new(&encaps_bytes).unwrap();
                    black_box(encaps.encapsulate());
                });
            });
            if let Some(others) = others {
                others(&mut group, Op::Encaps);
            }
            group.finish();

            let mut group = c.benchmark_group(concat!($name, "-decaps"));
            group.throughput(Throughput::Elements(1));
            group.bench_function("aws-lc-rs", |b| {
                let decaps = kem::DecapsulationKey::generate(&$aws).unwrap();
                let (ciphertext, _secret) =
                    decaps.encapsulation_key().unwrap().encapsulate().unwrap();
                let ciphertext = ciphertext.as_ref().to_vec();

                b.iter(|| {
                    let ciphertext = kem::Ciphertext::from(ciphertext.as_slice());
                    black_box(decaps.decapsulate(ciphertext).unwrap())
                })
            });
            group.bench_function("rustcrypto", |b| {
                let (decaps, encaps) = <$kem>::generate_keypair();
                let (ciphertext, _secret) = encaps.encapsulate();
                let ciphertext = ciphertext.as_slice().to_vec();

                b.iter(|| {
                    black_box(decaps.decapsulate_slice(&ciphertext).unwrap());
                });
            });
            if let Some(others) = others {
                others(&mut group, Op::Decaps);
            }
            group.finish();

            let mut group = c.benchmark_group(concat!($name, "-combined"));
            group.throughput(Throughput::Elements(1));
            group.bench_function("aws-lc-rs", |b| {
                b.iter(|| {
                    let decaps = kem::DecapsulationKey::generate(&$aws).unwrap();
                    let encaps_encoded = decaps.encapsulation_key().unwrap().key_bytes().unwrap();
                    let encaps =
                        kem::EncapsulationKey::new(&$aws, encaps_encoded.as_ref()).unwrap();
                    let (ciphertext, _secret) = encaps.encapsulate().unwrap();
                    black_box(decaps.decapsulate(ciphertext).unwrap())
                })
            });
            group.bench_function("rustcrypto", |b| {
                b.iter(|| {
                    let (decaps, encaps) = <$kem>::generate_keypair();
                    let encaps_encoded = encaps.to_bytes();
                    let encaps = <$encaps_key>::new(&encaps_encoded).unwrap();
                    let (ciphertext, _secret) = encaps.encapsulate();
                    black_box(decaps.decapsulate(&ciphertext));
                });
            });
            if let Some(others) = others {
                others(&mut group, Op::Combined);
            }
            group.finish();
        }
    };
}

mlkem!(
    mlkem512,
    "mlkem512",
    ml_kem::MlKem512,
    ml_kem::ml_kem_512::EncapsulationKey,
    kem::ML_KEM_512,
    None
);
mlkem!(
    mlkem768,
    "mlkem768",
    ml_kem::MlKem768,
    ml_kem::ml_kem_768::EncapsulationKey,
    kem::ML_KEM_768,
    Some(mlkem768_others)
);
mlkem!(
    mlkem1024,
    "mlkem1024",
    ml_kem::MlKem1024,
    ml_kem::ml_kem_1024::EncapsulationKey,
    kem::ML_KEM_1024,
    None
);

// libcrux is built with ML-KEM-768 only, and graviola has no other parameter set.
fn mlkem768_others(group: &mut BenchmarkGroup<'_, WallTime>, op: Op) {
    use graviola::key_agreement::mlkem768 as graviola768;
    use libcrux_ml_kem::mlkem768 as libcrux768;
    use ml_kem::MlKem768;

    fn random<const N: usize>() -> [u8; N] {
        let mut rand = [0u8; N];
        getrandom::fill(&mut rand).unwrap();
        rand
    }

    match op {
        Op::Keygen => {
            group.bench_function("libcrux-ml-kem", |b| {
                b.iter(|| {
                    black_box(libcrux768::generate_key_pair(random()).into_parts());
                });
            });
            group.bench_function("graviola", |b| {
                b.iter(|| {
                    black_box(graviola768::DecapKey::generate().unwrap());
                });
            });
        }
        Op::Encaps => {
            let (rc_decaps, rc_encaps) = MlKem768::generate_keypair();
            let rc_encaps_bytes = rc_encaps.to_bytes();

            group.bench_function("libcrux-ml-kem", |b| {
                let encaps =
                    libcrux768::MlKem768PublicKey::try_from(rc_encaps_bytes.as_slice()).unwrap();
                let (ciphertext, secret) = libcrux768::encapsulate(&encaps, random());
                assert_eq!(
                    rc_decaps.decapsulate_slice(ciphertext.as_slice()).unwrap()[..],
                    secret
                );

                let (_, encaps) = libcrux768::generate_key_pair(random()).into_parts();
                let encaps_bytes = encaps.as_slice().to_vec();

                b.iter(|| {
                    let encaps =
                        libcrux768::MlKem768PublicKey::try_from(encaps_bytes.as_slice()).unwrap();
                    black_box(libcrux768::encapsulate(&encaps, random()))
                });
            });
            group.bench_function("graviola", |b| {
                let encaps = graviola768::EncapKey::from_bytes(&rc_encaps_bytes.0).unwrap();
                let (secret, ciphertext) = encaps.encaps().unwrap();
                assert_eq!(
                    rc_decaps.decapsulate_slice(ciphertext.as_ref()).unwrap()[..],
                    *secret.as_ref()
                );

                let encaps_bytes = graviola768::DecapKey::generate()
                    .unwrap()
                    .encapsulation_key()
                    .as_bytes();

                b.iter(|| {
                    let encaps = graviola768::EncapKey::from_bytes(&encaps_bytes).unwrap();
                    black_box(encaps.encaps().unwrap());
                });
            });
        }
        Op::Decaps => {
            group.bench_function("libcrux-ml-kem", |b| {
                let (decaps, encaps) = libcrux768::generate_key_pair(random()).into_parts();
                let rc_encaps =
                    ml_kem::ml_kem_768::EncapsulationKey::new_from_slice(encaps.as_slice())
                        .unwrap();
                let (ciphertext, secret) = rc_encaps.encapsulate();
                let ciphertext = ciphertext.as_slice().to_vec();
                let decapsulate = || {
                    let ciphertext =
                        libcrux768::MlKem768Ciphertext::try_from(ciphertext.as_slice()).unwrap();
                    libcrux768::decapsulate(&decaps, &ciphertext)
                };
                assert_eq!(decapsulate(), secret[..]);

                b.iter(|| black_box(decapsulate()));
            });
            group.bench_function("graviola", |b| {
                let decap = graviola768::DecapKey::generate().unwrap();
                let rc_encaps = ml_kem::ml_kem_768::EncapsulationKey::new_from_slice(
                    &decap.encapsulation_key().as_bytes(),
                )
                .unwrap();
                let (ciphertext, secret) = rc_encaps.encapsulate();
                let ciphertext = graviola768::Ciphertext::from(ciphertext.0);
                assert_eq!(decap.decaps_internal(&ciphertext).as_ref()[..], secret[..]);

                b.iter(|| {
                    black_box(decap.decaps_internal(&ciphertext));
                });
            });
        }
        Op::Combined => {
            group.bench_function("libcrux-ml-kem", |b| {
                b.iter(|| {
                    let (decaps, encaps) = libcrux768::generate_key_pair(random()).into_parts();
                    let encaps_encoded = encaps.as_slice();
                    let encaps = libcrux768::MlKem768PublicKey::from(encaps_encoded);
                    let (ciphertext, _secret) = libcrux768::encapsulate(&encaps, random());
                    black_box(libcrux768::decapsulate(&decaps, &ciphertext));
                });
            });
            group.bench_function("graviola", |b| {
                b.iter(|| {
                    let decap = graviola768::DecapKey::generate().unwrap();
                    let encap_encoded = decap.encapsulation_key().as_bytes();
                    let encap = graviola768::EncapKey::from_bytes(&encap_encoded).unwrap();
                    let (_ss, ciphertext) = encap.encaps().unwrap();
                    black_box(decap.decaps_internal(&ciphertext));
                });
            });
        }
    }
}

criterion_group!(benches, mlkem512, mlkem768, mlkem1024);
criterion_main!(benches);
