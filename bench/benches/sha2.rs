// Ported from graviola-bench/benches/sha2.rs of graviola at 8e9010ad7c46
// (https://github.com/ctz/graviola), licensed Apache-2.0 OR ISC OR MIT-0.
//
// SHA-1, SHA-384 and the agreement checks are added.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use sha2::Digest;

fn hash_ring(alg: &'static ring::digest::Algorithm, data: &[u8]) -> ring::digest::Digest {
    let mut ctx = ring::digest::Context::new(alg);
    ctx.update(data);
    ctx.finish()
}

type HashFn<const N: usize> = fn(&[u8]) -> [u8; N];

fn hash_aws(alg: &'static aws_lc_rs::digest::Algorithm, data: &[u8]) -> aws_lc_rs::digest::Digest {
    let mut ctx = aws_lc_rs::digest::Context::new(alg);
    ctx.update(data);
    ctx.finish()
}

fn hash_rc<D: Digest>(data: &[u8]) -> sha2::digest::Output<D> {
    let mut ctx = D::new();
    ctx.update(data);
    ctx.finalize()
}

fn hash_graviola_sha256(data: &[u8]) -> [u8; 32] {
    let mut ctx = graviola::hashing::sha2::Sha256Context::new();
    ctx.update(data);
    ctx.finish()
}

fn hash_graviola_sha384(data: &[u8]) -> [u8; 48] {
    let mut ctx = graviola::hashing::sha2::Sha384Context::new();
    ctx.update(data);
    ctx.finish()
}

fn hash_graviola_sha512(data: &[u8]) -> [u8; 64] {
    let mut ctx = graviola::hashing::sha2::Sha512Context::new();
    ctx.update(data);
    ctx.finish()
}

fn bench<D: Digest, const N: usize>(
    c: &mut Criterion,
    name: &str,
    ring: &'static ring::digest::Algorithm,
    aws: &'static aws_lc_rs::digest::Algorithm,
    graviola: Option<HashFn<N>>,
) {
    let mut group = c.benchmark_group(name);
    for (size, size_name) in [(32, "32B"), (8192, "8KB"), (65536, "64KB")] {
        let input = vec![0u8; size];
        group.throughput(Throughput::Bytes(size as u64));

        let expected = hash_rc::<D>(&input);
        assert_eq!(hash_ring(ring, &input).as_ref(), expected.as_slice());
        assert_eq!(hash_aws(aws, &input).as_ref(), expected.as_slice());

        group.bench_with_input(BenchmarkId::new("ring", size_name), &input, |b, input| {
            b.iter(|| hash_ring(ring, input))
        });
        group.bench_with_input(
            BenchmarkId::new("aws-lc-rs", size_name),
            &input,
            |b, input| b.iter(|| hash_aws(aws, input)),
        );
        group.bench_with_input(
            BenchmarkId::new("rustcrypto", size_name),
            &input,
            |b, input| b.iter(|| hash_rc::<D>(input)),
        );
        if let Some(hash_graviola) = graviola {
            assert_eq!(hash_graviola(&input)[..], expected[..]);
            group.bench_with_input(
                BenchmarkId::new("graviola", size_name),
                &input,
                |b, input| b.iter(|| hash_graviola(input)),
            );
        }
    }
}

fn sha1(c: &mut Criterion) {
    bench::<sha1::Sha1, 20>(
        c,
        "sha1",
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        None,
    );
}

fn sha256(c: &mut Criterion) {
    bench::<sha2::Sha256, 32>(
        c,
        "sha256",
        &ring::digest::SHA256,
        &aws_lc_rs::digest::SHA256,
        Some(hash_graviola_sha256),
    );
}

fn sha384(c: &mut Criterion) {
    bench::<sha2::Sha384, 48>(
        c,
        "sha384",
        &ring::digest::SHA384,
        &aws_lc_rs::digest::SHA384,
        Some(hash_graviola_sha384),
    );
}

fn sha512(c: &mut Criterion) {
    bench::<sha2::Sha512, 64>(
        c,
        "sha512",
        &ring::digest::SHA512,
        &aws_lc_rs::digest::SHA512,
        Some(hash_graviola_sha512),
    );
}

criterion_group!(benches, sha1, sha256, sha384, sha512);
criterion_main!(benches);
