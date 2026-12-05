// Ported from graviola-bench/benches/hmac.rs of graviola at 8e9010ad7c46
// (https://github.com/ctz/graviola), licensed Apache-2.0 OR ISC OR MIT-0.
//
// The agreement checks are added.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use hmac::{KeyInit, Mac};

const KEY: [u8; 48] = [0xff; 48];

fn mac_ring(alg: ring::hmac::Algorithm, data: &[u8]) -> ring::hmac::Tag {
    let mut ctx = ring::hmac::Context::with_key(&ring::hmac::Key::new(alg, &KEY));
    ctx.update(data);
    ctx.sign()
}

fn mac_aws(alg: aws_lc_rs::hmac::Algorithm, data: &[u8]) -> aws_lc_rs::hmac::Tag {
    let mut ctx = aws_lc_rs::hmac::Context::with_key(&aws_lc_rs::hmac::Key::new(alg, &KEY));
    ctx.update(data);
    ctx.sign()
}

fn mac_rc<M: Mac + KeyInit>(data: &[u8]) -> hmac::digest::Output<M> {
    let mut ctx = <M as KeyInit>::new_from_slice(&KEY).unwrap();
    ctx.update(data);
    ctx.finalize().into_bytes()
}

fn mac_graviola_sha256(data: &[u8]) -> [u8; 32] {
    let mut ctx = graviola::hashing::hmac::Hmac::<graviola::hashing::Sha256>::new(KEY);
    ctx.update(data);
    ctx.finish().as_ref().try_into().unwrap()
}

fn mac_graviola_sha384(data: &[u8]) -> [u8; 48] {
    let mut ctx = graviola::hashing::hmac::Hmac::<graviola::hashing::Sha384>::new(KEY);
    ctx.update(data);
    ctx.finish().as_ref().try_into().unwrap()
}

fn bench<M: Mac + KeyInit, const N: usize>(
    c: &mut Criterion,
    name: &str,
    ring: ring::hmac::Algorithm,
    aws: aws_lc_rs::hmac::Algorithm,
    mac_graviola: fn(&[u8]) -> [u8; N],
) {
    let mut group = c.benchmark_group(name);
    for (size, size_name) in [(32, "32B"), (2048, "2KB")] {
        let input = vec![0u8; size];
        group.throughput(Throughput::Elements(1));

        let expected = mac_rc::<M>(&input);
        assert_eq!(mac_ring(ring, &input).as_ref(), expected.as_slice());
        assert_eq!(mac_aws(aws, &input).as_ref(), expected.as_slice());
        assert_eq!(mac_graviola(&input)[..], expected[..]);

        group.bench_with_input(BenchmarkId::new("ring", size_name), &input, |b, input| {
            b.iter(|| mac_ring(ring, input))
        });
        group.bench_with_input(
            BenchmarkId::new("aws-lc-rs", size_name),
            &input,
            |b, input| b.iter(|| mac_aws(aws, input)),
        );
        group.bench_with_input(
            BenchmarkId::new("rustcrypto", size_name),
            &input,
            |b, input| b.iter(|| mac_rc::<M>(input)),
        );
        group.bench_with_input(
            BenchmarkId::new("graviola", size_name),
            &input,
            |b, input| b.iter(|| mac_graviola(input)),
        );
    }
}

fn sha256(c: &mut Criterion) {
    bench::<hmac::Hmac<sha2::Sha256>, 32>(
        c,
        "hmac-sha256",
        ring::hmac::HMAC_SHA256,
        aws_lc_rs::hmac::HMAC_SHA256,
        mac_graviola_sha256,
    );
}

fn sha384(c: &mut Criterion) {
    bench::<hmac::Hmac<sha2::Sha384>, 48>(
        c,
        "hmac-sha384",
        ring::hmac::HMAC_SHA384,
        aws_lc_rs::hmac::HMAC_SHA384,
        mac_graviola_sha384,
    );
}

criterion_group!(benches, sha256, sha384);
criterion_main!(benches);
