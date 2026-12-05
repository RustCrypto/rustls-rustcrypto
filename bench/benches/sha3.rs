// Ported from graviola-bench/benches/sha3.rs of graviola at 8e9010ad7c46
// (https://github.com/ctz/graviola), licensed Apache-2.0 OR ISC OR MIT-0.
//
// SHA3-384, SHA3-512 and the agreement checks are added.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use sha3::Digest;
use shake::{ExtendableOutput, XofReader};

const SHAKE128_INPUT: &[u8] = &[0u8; 128];
const SHAKE128_OUTPUT: usize = 8192;

type HashFn<const N: usize> = fn(&[u8]) -> [u8; N];

fn hash_aws(alg: &'static aws_lc_rs::digest::Algorithm, data: &[u8]) -> aws_lc_rs::digest::Digest {
    let mut ctx = aws_lc_rs::digest::Context::new(alg);
    ctx.update(data);
    ctx.finish()
}

fn hash_rc<D: Digest>(data: &[u8]) -> sha3::digest::Output<D> {
    let mut ctx = D::new();
    ctx.update(data);
    ctx.finalize()
}

fn hash_graviola_sha3_256(data: &[u8]) -> [u8; 32] {
    let mut ctx = graviola::hashing::sha3::Sha3_256Context::new();
    ctx.update(data);
    ctx.finish()
}

fn shake128_rc() -> [u8; SHAKE128_OUTPUT] {
    let mut ctx = shake::Shake128::default();
    shake::Update::update(&mut ctx, SHAKE128_INPUT);
    let mut ctx = ctx.finalize_xof();
    let mut buf = [0u8; SHAKE128_OUTPUT];
    ctx.read(&mut buf);
    buf
}

fn shake128_graviola() -> [u8; SHAKE128_OUTPUT] {
    let mut ctx = graviola::hashing::sha3::Shake128::new(&[SHAKE128_INPUT]);
    let mut buf = [0u8; SHAKE128_OUTPUT];
    ctx.read(&mut buf);
    buf
}

fn bench<D: Digest>(
    c: &mut Criterion,
    name: &str,
    aws: &'static aws_lc_rs::digest::Algorithm,
    graviola: Option<HashFn<32>>,
) {
    let mut group = c.benchmark_group(name);
    for (size, size_name) in [(32, "32B"), (8192, "8KB"), (65536, "64KB")] {
        let input = vec![0u8; size];
        group.throughput(Throughput::Bytes(size as u64));

        let expected = hash_rc::<D>(&input);
        assert_eq!(hash_aws(aws, &input).as_ref(), expected.as_slice());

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

fn sha3_256(c: &mut Criterion) {
    bench::<sha3::Sha3_256>(
        c,
        "sha3-256",
        &aws_lc_rs::digest::SHA3_256,
        Some(hash_graviola_sha3_256),
    );
}

fn sha3_384(c: &mut Criterion) {
    bench::<sha3::Sha3_384>(c, "sha3-384", &aws_lc_rs::digest::SHA3_384, None);
}

fn sha3_512(c: &mut Criterion) {
    bench::<sha3::Sha3_512>(c, "sha3-512", &aws_lc_rs::digest::SHA3_512, None);
}

// aws-lc-rs and ring have no SHAKE.
fn shake128(c: &mut Criterion) {
    assert_eq!(shake128_rc(), shake128_graviola());
    c.bench_function("shake128/rustcrypto", |b| b.iter(shake128_rc));
    c.bench_function("shake128/graviola", |b| b.iter(shake128_graviola));
}

criterion_group!(benches, sha3_256, sha3_384, sha3_512, shake128);
criterion_main!(benches);
