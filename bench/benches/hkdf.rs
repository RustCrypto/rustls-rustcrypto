//! HKDF extract and expand with the input sizes of the TLS 1.3 key schedule.
//!
//! aws-lc-rs keeps the input of an extract and computes it inside the expand,
//! so only the `-extract-expand` groups compare it with the others.

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hkdf::{GenericHkdf, HmacImpl};
use hmac::{Hmac, digest::Output};

const IKM: [u8; 32] = [0x0b; 32];
const INFO: [u8; 50] = [0xf0; 50];

struct OkmLen(usize);

impl ring::hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl aws_lc_rs::hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand_ring(prk: &ring::hkdf::Prk, okm: &mut [u8]) {
    prk.expand(&[&INFO], OkmLen(okm.len()))
        .unwrap()
        .fill(okm)
        .unwrap();
}

fn expand_aws(prk: &aws_lc_rs::hkdf::Prk, okm: &mut [u8]) {
    prk.expand(&[&INFO], OkmLen(okm.len()))
        .unwrap()
        .fill(okm)
        .unwrap();
}

fn bench<H: HmacImpl>(
    c: &mut Criterion,
    name: &str,
    ring: ring::hkdf::Algorithm,
    aws: aws_lc_rs::hkdf::Algorithm,
) {
    let salt = Output::<H>::default();
    let okm_len = salt.len();

    let prk_ring = ring::hkdf::Salt::new(ring, &salt).extract(&IKM);
    let prk_aws = aws_lc_rs::hkdf::Salt::new(aws, &salt).extract(&IKM);
    let (_, prk_rc) = GenericHkdf::<H>::extract(Some(&salt), &IKM);

    let mut expected = vec![0u8; okm_len];
    prk_rc.expand(&INFO, &mut expected).unwrap();
    let mut okm = vec![0u8; okm_len];
    expand_ring(&prk_ring, &mut okm);
    assert_eq!(okm, expected);
    expand_aws(&prk_aws, &mut okm);
    assert_eq!(okm, expected);

    let mut group = c.benchmark_group(format!("{name}-extract"));
    group.throughput(Throughput::Elements(1));
    group.bench_function("ring", |b| {
        b.iter(|| ring::hkdf::Salt::new(ring, &salt).extract(&IKM))
    });
    group.bench_function("aws-lc-rs", |b| {
        b.iter(|| aws_lc_rs::hkdf::Salt::new(aws, &salt).extract(&IKM))
    });
    group.bench_function("rustcrypto", |b| {
        b.iter(|| GenericHkdf::<H>::extract(Some(&salt), &IKM))
    });
    group.finish();

    let mut group = c.benchmark_group(format!("{name}-expand"));
    group.throughput(Throughput::Elements(1));
    group.bench_function("ring", |b| {
        b.iter(|| {
            let mut okm = [0u8; 64];
            expand_ring(&prk_ring, &mut okm[..okm_len]);
            okm
        })
    });
    group.bench_function("aws-lc-rs", |b| {
        b.iter(|| {
            let mut okm = [0u8; 64];
            expand_aws(&prk_aws, &mut okm[..okm_len]);
            okm
        })
    });
    group.bench_function("rustcrypto", |b| {
        b.iter(|| {
            let mut okm = [0u8; 64];
            prk_rc.expand(&INFO, &mut okm[..okm_len]).unwrap();
            okm
        })
    });
    group.finish();

    let mut group = c.benchmark_group(format!("{name}-extract-expand"));
    group.throughput(Throughput::Elements(1));
    group.bench_function("ring", |b| {
        b.iter(|| {
            let mut okm = [0u8; 64];
            let prk = ring::hkdf::Salt::new(ring, &salt).extract(&IKM);
            expand_ring(&prk, &mut okm[..okm_len]);
            okm
        })
    });
    group.bench_function("aws-lc-rs", |b| {
        b.iter(|| {
            let mut okm = [0u8; 64];
            let prk = aws_lc_rs::hkdf::Salt::new(aws, &salt).extract(&IKM);
            expand_aws(&prk, &mut okm[..okm_len]);
            okm
        })
    });
    group.bench_function("rustcrypto", |b| {
        b.iter(|| {
            let mut okm = [0u8; 64];
            let (_, prk) = GenericHkdf::<H>::extract(Some(&salt), &IKM);
            prk.expand(&INFO, &mut okm[..okm_len]).unwrap();
            okm
        })
    });
    group.finish();
}

fn sha256(c: &mut Criterion) {
    bench::<Hmac<sha2::Sha256>>(
        c,
        "hkdf-sha256",
        ring::hkdf::HKDF_SHA256,
        aws_lc_rs::hkdf::HKDF_SHA256,
    );
}

fn sha384(c: &mut Criterion) {
    bench::<Hmac<sha2::Sha384>>(
        c,
        "hkdf-sha384",
        ring::hkdf::HKDF_SHA384,
        aws_lc_rs::hkdf::HKDF_SHA384,
    );
}

criterion_group!(benches, sha256, sha384);
criterion_main!(benches);
