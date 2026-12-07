# rustls-rustcrypto benchmarks

## Purpose

This crate measures two things:

1. The RustCrypto crates under this provider, case by case against aws-lc-rs,
   ring and graviola.
2. The provider itself in TLS 1.3 handshakes and record transfer through
   rustls 0.23, against the aws-lc-rs, ring and graviola providers.

graviola's benchmarks set the targets, and aws-lc-rs is the reference. The crate
is not published. It has its own `[workspace]` table and lock file, so its
dependencies stay out of the provider's dependency graph.

## Layout

| Path | Content |
|---|---|
| `benches/*.rs` | One criterion bench target per file |
| `src/main.rs` | The `report` binary. It turns criterion's results into Markdown tables. |
| `testdata/rsa2048.der` | The RSA key of graviola's benches |

Every bench asserts, before it measures, that the implementations agree: equal
ciphertexts, digests and shared secrets, and signatures of one implementation
verifying under another. A broken path fails the run.

## Running

The commands are the same on aarch64 and x86_64. The build needs a C compiler
and CMake for aws-lc-rs. Run them in this directory.

```sh
# Build everything, then run every case once without measuring.
cargo bench --locked --no-run
cargo bench --locked -- --test

# Measure. The earlier baselines used 1 s warm-up and 3 s measurement.
cargo bench --locked -- --warm-up-time 1 --measurement-time 3

# Measure one target or one group.
cargo bench --locked --bench p256 -- --warm-up-time 1 --measurement-time 3
cargo bench --locked --bench aead -- 'aes256-gcm'

# Print one table per group from target/criterion.
cargo run --release --locked --bin report
cargo run --release --locked --bin report -- path/to/criterion
```

- The build uses the release profile and default `RUSTFLAGS`. Set no
  `target-cpu`: the crates select their backends at run time.
- The `rsa2048-key-generation` group runs only when `NOISY_BENCHMARKS` is set
  at build time, as in graviola.
- The `tls` target takes the longest. It has 130 cases.
- On a second machine, copy this repository and the checkouts of the patch
  block side by side, without `.git` and `target`.

### Report

`report` reads every `new/benchmark.json` and `new/estimates.json` under the
directory and prints criterion's median per case. Each table has one column per
implementation and the ratios `rustcrypto / aws-lc-rs` and
`rustcrypto / graviola`. A ratio below 1 means RustCrypto is faster. The cases
`dalek`, `p256-rustcrypto` and `p384-rustcrypto` keep graviola's labels and
land in the `rustcrypto` column.

## Which RustCrypto crates are measured

The `[patch.crates-io]` block of `Cargo.toml` replaces these crates with the
local checkouts and their provasm backends:

| Crate | Checkout | Branch |
|---|---|---|
| `aes-gcm` | `../../aeads/aes-gcm` | `provasm-backend` |
| `curve25519-dalek`, `ed25519-dalek`, `x25519-dalek` | `../../curve25519-dalek` | `provasm-backend` |
| `ml-dsa` | `../../signatures` | `provasm-backend` |
| `ml-kem`, `module-lattice` | `../../KEMs-next` | `provasm-backend-wipe-next` |
| `p256`, `p384`, `primeorder`, `primefield`, `wnaf` | `../../elliptic-curves` | `provasm-backend` |
| `rsa` | `../../rsa` | `cached-base-blinding` |
| `crypto-bigint` | `../../crypto-bigint` | `provasm-backend` |

The two RSA changes are off unless asked for: `--features rsa-base-blinding-only` blinds only the
base of a private operation, `--features rsa-cached-base-blinding` also keeps the blinding pair
with the key, and `--features rsa-provasm` uses the verified Montgomery routines
on x86_64.

Those checkouts depend on `../../provasm/crates` by path. All other RustCrypto
crates come from crates.io at the versions of `Cargo.lock`. The lock file holds
`crypto-bigint` 0.7.11. graviola's own lock file pins 0.7.8, which doubles the
P-256 times.

To measure the crates.io releases, remove the `[patch.crates-io]` block and run
`cargo update -p aes-gcm -p p256 -p p384 -p primeorder -p primefield -p wnaf`.
Restore the block and `Cargo.lock` afterwards.

The patch applies to the whole graph, so the provider in the `tls` target runs
on the same patched crates.

## Limits

- **The `tls` target measures the provider's default features.** Cargo unifies
  features across this crate, so the provider here always has
  `precomputed-tables`, even if a later change turns the feature off by default.
- **aws-lc-rs computes an HKDF extract inside the expand.** Only the
  `hkdf-*-extract-expand` groups compare it with the other implementations.
- **ML-DSA signing is the randomized variant** on both sides, and verification
  includes decoding the public key.
- **The AEAD cases copy the input** before sealing or opening, as graviola's
  benches do.
- **The key wrap case sets up the key in every iteration**, because an
  aws-lc-rs key is consumed by one wrap.
- **X25519MLKEM768 has no primitive case.** Neither aws-lc-rs nor a RustCrypto
  crate has it as a primitive. It runs in the `tls` target, which takes its
  groups from the provider.

## Coverage

The list follows the algorithms of aws-lc-rs 1.19. "RC" is RustCrypto, "aws"
is aws-lc-rs.

| Algorithm | Benchmarked | Implementations | Target |
|---|---|---|---|
| AES-128-GCM, AES-256-GCM, seal and open | yes | RC, aws, ring, graviola | `aead` |
| AES-192-GCM, seal and open | yes | RC, aws | `aead` |
| AES-128-GCM-SIV, AES-256-GCM-SIV, seal and open | yes | RC, aws | `aead` |
| ChaCha20-Poly1305, seal and open | yes | RC, aws, ring, graviola | `aead` |
| XChaCha20-Poly1305, seal (not in aws-lc-rs) | yes | RC, graviola | `aead` |
| SHA-1 | yes | RC, aws, ring | `sha2` |
| SHA-256, SHA-384, SHA-512 | yes | RC, aws, ring, graviola | `sha2` |
| SHA-224, SHA-512/256 | no | | |
| SHA3-256 | yes | RC, aws, graviola | `sha3` |
| SHA3-384, SHA3-512 | yes | RC, aws | `sha3` |
| SHAKE128 (unstable in aws-lc-rs) | yes | RC, graviola | `sha3` |
| HMAC-SHA256, HMAC-SHA384 | yes | RC, aws, ring, graviola | `hmac` |
| HMAC-SHA1, HMAC-SHA224, HMAC-SHA512 | no | | |
| HKDF-SHA256, HKDF-SHA384, extract and expand | yes | RC, aws, ring | `hkdf` |
| HKDF-SHA1, HKDF-SHA512 | no | | |
| PBKDF2-HMAC-SHA256 | yes | RC, aws, ring | `misc` |
| PBKDF2 with SHA-1, SHA-384, SHA-512 | no | | |
| X25519 | yes | RC, aws, ring, graviola | `x25519` |
| ECDH P-256, P-384 | yes | RC, aws, ring, graviola | `p256`, `p384` |
| ECDH P-521 | yes | RC, aws | `curves` |
| ECDSA P-256, P-384, fixed encoding, sign and verify | yes | RC, aws, ring, graviola | `p256`, `p384` |
| ECDSA P-521, secp256k1, fixed encoding, sign and verify | yes | RC, aws | `curves` |
| ECDSA with ASN.1 encoding, other hash pairings | no | | |
| Ed25519 keygen, sign, verify | yes | RC, aws, ring, graviola | `ed25519` |
| RSA-2048 PKCS#1 v1.5 and PSS, SHA-256, sign and verify | yes | RC, aws, ring, graviola | `rsa_priv`, `rsa_pub` |
| RSA-2048 key generation | with `NOISY_BENCHMARKS` | RC, aws, graviola | `rsa_gen` |
| RSA-3072, -4096, -8192, SHA-384, SHA-512 | no | | |
| RSA OAEP | no | | |
| ML-KEM-512, ML-KEM-1024 | yes | RC, aws | `mlkem` |
| ML-KEM-768 | yes | RC, aws, graviola, libcrux | `mlkem` |
| ML-DSA-44, -65, -87 keygen, sign, verify | yes | RC, aws | `mldsa` |
| AES-256 key wrap | yes | RC, aws | `misc` |
| AES-128 key wrap, key wrap with padding | no | | |
| CMAC-AES128 | yes | RC, aws | `misc` |
| CMAC with AES-192, AES-256, 3DES | no | | |
| Block modes: AES-CBC, -CTR, -ECB, -CFB, ChaCha20, DES | no | | |
| KBKDF, SSKDF, SSH KDF, TLS 1.2 PRF | no | | |
| X25519MLKEM768 | in TLS 1.3 handshakes | this provider, aws, graviola | `tls` |
| TLS 1.3 full handshake, client and server time | yes | this provider, aws, ring, graviola | `tls` |
| TLS 1.3 record transfer, send and receive | yes | this provider, aws, ring, graviola | `tls` |
| TLS 1.2, resumption, client authentication | no | | |

The uncovered rows are outside the provider's needs, except TLS 1.2.

The `tls` target runs the provider's four key exchange groups
(X25519MLKEM768, X25519, secp256r1, secp384r1) with ECDSA P-256, Ed25519,
RSA-2048 and ML-DSA-65 certificates on the provider's first TLS 1.3 suite, and the provider's three TLS 1.3 suites in
record transfer with 16 KiB records. `rustls-graviola` 0.4.6 builds against
rustls 0.23.

## Attribution

These files are ported from `graviola-bench/benches` of
[graviola](https://github.com/ctz/graviola) at commit
`8e9010ad7c46e36ef7c3226edefd2db7920ca94b` (0.4.6), by Joseph Birr-Pixton and
the graviola contributors, licensed Apache-2.0 OR ISC OR MIT-0:

| File here | graviola file |
|---|---|
| `benches/aead.rs` | `aes_gcm.rs`, `chacha20poly1305.rs`, `xchacha20poly1305.rs` |
| `benches/sha2.rs`, `sha3.rs`, `hmac.rs` | the same names |
| `benches/x25519.rs`, `p256.rs`, `p384.rs`, `ed25519.rs` | the same names |
| `benches/rsa_gen.rs`, `rsa_priv.rs`, `rsa_pub.rs` | the same names |
| `benches/mlkem.rs` | `mlkem768.rs` |
| `testdata/rsa2048.der` | `graviola/src/high/rsa/rsa2048.der` |

The group and case names are graviola's, so earlier results stay comparable.
The OpenSSL cases are removed. Each file's header lists what was added.

The transfer loop of `benches/tls.rs` follows `rustls-bench` of
[rustls](https://github.com/rustls/rustls) 0.23, licensed
Apache-2.0 OR ISC OR MIT.
