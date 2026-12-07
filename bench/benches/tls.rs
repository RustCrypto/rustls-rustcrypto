//! TLS 1.3 full handshakes and record transfer through rustls, once per provider.
//!
//! The cases are the key exchange groups and TLS 1.3 cipher suites this crate's
//! provider offers. The transfer loop and the split into client and server time
//! follow rustls-bench of rustls 0.23.

use std::io::{self, Read, Write};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SignatureAlgorithm};
use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::NoServerSessionStorage;
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, ConnectionCommon, HandshakeKind, NamedGroup,
    RootCertStore, ServerConfig, ServerConnection, SideData,
};

const RECORD_LEN: usize = 16_384;

// rustls deprecates the ring provider, which has no post-quantum algorithms.
#[allow(deprecated)]
fn providers() -> [(&'static str, CryptoProvider); 4] {
    [
        ("rustcrypto", rustls_rustcrypto::default_provider()),
        (
            "aws-lc-rs",
            CryptoProvider {
                kx_groups: rustls::crypto::aws_lc_rs::ALL_KX_GROUPS.to_vec(),
                ..rustls::crypto::aws_lc_rs::default_provider()
            },
        ),
        (
            "ring",
            CryptoProvider {
                kx_groups: rustls::crypto::ring::ALL_KX_GROUPS.to_vec(),
                ..rustls::crypto::ring::default_provider()
            },
        ),
        ("graviola", rustls_graviola::default_provider()),
    ]
}

fn tls13_suites(provider: &CryptoProvider) -> Vec<CipherSuite> {
    provider
        .cipher_suites
        .iter()
        .filter(|suite| suite.tls13().is_some())
        .map(|suite| suite.suite())
        .collect()
}

struct Identity {
    name: &'static str,
    root: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl Identity {
    fn generate(name: &'static str, alg: &'static SignatureAlgorithm) -> Self {
        let root_key = KeyPair::generate_for(alg).unwrap();
        let mut root_params = CertificateParams::new(Vec::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).unwrap();
        let issuer = Issuer::new(root_params, root_key);

        let key = KeyPair::generate_for(alg).unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        Self {
            name,
            root: root.der().clone(),
            chain: vec![leaf.der().clone()],
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        }
    }
}

// The provider is cut down to one group and one suite, so the handshake negotiates those.
fn configs(
    mut provider: CryptoProvider,
    identity: &Identity,
    kx: NamedGroup,
    suite: CipherSuite,
) -> Result<(Arc<ClientConfig>, Arc<ServerConfig>), String> {
    provider.kx_groups.retain(|group| group.name() == kx);
    provider.cipher_suites.retain(|s| s.suite() == suite);
    if provider.kx_groups.is_empty() {
        return Err(format!("no {kx:?} key exchange group"));
    }
    if provider.cipher_suites.is_empty() {
        return Err(format!("no {suite:?} cipher suite"));
    }
    let provider = Arc::new(provider);

    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            identity.chain.clone(),
            PrivateKeyDer::Pkcs8(identity.key.clone_key()),
        )
        .map_err(|err| format!("server key: {err}"))?;
    server.session_storage = Arc::new(NoServerSessionStorage {});
    server.send_tls13_tickets = 0;

    let mut roots = RootCertStore::empty();
    roots.add(identity.root.clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = Resumption::disabled();
    Ok((Arc::new(client), Arc::new(server)))
}

fn time<T>(total: &mut Duration, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    *total += start.elapsed();
    out
}

// The returned time is what `right` spent, including its read of `expect_data` plaintext bytes.
fn transfer<L, R, LS, RS>(
    tls: &mut [u8],
    left: &mut L,
    right: &mut R,
    expect_data: Option<usize>,
) -> Duration
where
    L: DerefMut + Deref<Target = ConnectionCommon<LS>>,
    R: DerefMut + Deref<Target = ConnectionCommon<RS>>,
    LS: SideData,
    RS: SideData,
{
    let mut read_time = Duration::ZERO;
    let mut data_left = expect_data;
    let mut sink = [0u8; RECORD_LEN];
    loop {
        let mut len = 0;
        while left.wants_write() {
            let written = left.write_tls(&mut &mut tls[len..]).unwrap();
            if written == 0 {
                break;
            }
            len += written;
        }
        if len == 0 {
            return read_time;
        }

        let mut offset = 0;
        while offset < len {
            let start = Instant::now();
            offset += right.read_tls(&mut &tls[offset..len]).unwrap();
            right.process_new_packets().unwrap();
            if let Some(data_left) = &mut data_left {
                while *data_left > 0 {
                    match right.reader().read(&mut sink) {
                        Ok(n) => *data_left -= n,
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => panic!("read: {err}"),
                    }
                }
            }
            read_time += start.elapsed();
        }
    }
}

struct Handshake {
    client: ClientConnection,
    server: ServerConnection,
    client_time: Duration,
    server_time: Duration,
}

fn handshake(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>, tls: &mut [u8]) -> Handshake {
    let mut client_time = Duration::ZERO;
    let mut server_time = Duration::ZERO;
    let mut client = time(&mut client_time, || {
        ClientConnection::new(client.clone(), ServerName::try_from("localhost").unwrap()).unwrap()
    });
    let mut server = time(&mut server_time, || {
        ServerConnection::new(server.clone()).unwrap()
    });
    for _ in 0..2 {
        time(&mut server_time, || {
            transfer(tls, &mut client, &mut server, None)
        });
        time(&mut client_time, || {
            transfer(tls, &mut server, &mut client, None)
        });
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    Handshake {
        client,
        server,
        client_time,
        server_time,
    }
}

fn connect(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
    tls: &mut [u8],
    kx: NamedGroup,
    suite: CipherSuite,
) -> Handshake {
    let mut hs = handshake(client, server, tls);
    assert_eq!(hs.client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(hs.server.handshake_kind(), Some(HandshakeKind::Full));
    let negotiated_kx = hs.client.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(negotiated_kx, kx);
    let negotiated_suite = hs.client.negotiated_cipher_suite().unwrap().suite();
    assert_eq!(negotiated_suite, suite);

    hs.client.writer().write_all(b"ping").unwrap();
    transfer(tls, &mut hs.client, &mut hs.server, Some(4));
    hs.server.writer().write_all(b"pong").unwrap();
    transfer(tls, &mut hs.server, &mut hs.client, Some(4));
    hs
}

fn handshakes(c: &mut Criterion) {
    let identities = [
        Identity::generate("ecdsa-p256", &rcgen::PKCS_ECDSA_P256_SHA256),
        Identity::generate("ed25519", &rcgen::PKCS_ED25519),
        Identity::generate("rsa2048", &rcgen::PKCS_RSA_SHA256),
        Identity::generate("mldsa65", &rcgen::PKCS_ML_DSA_65),
    ];
    let ours = rustls_rustcrypto::default_provider();
    let suite = tls13_suites(&ours)[0];
    let mut tls = vec![0u8; 262_144];

    for side in ["client", "server"] {
        let mut group = c.benchmark_group(format!("tls13-handshake-{side}"));
        group.throughput(Throughput::Elements(1));
        for identity in &identities {
            for kx in ours.kx_groups.iter().map(|group| group.name()) {
                let case = format!("{}-{kx:?}", identity.name);
                for (name, provider) in providers() {
                    let (client, server) = match configs(provider, identity, kx, suite) {
                        Ok(configs) => configs,
                        Err(reason) => {
                            eprintln!("skipped {name}/{case}: {reason}");
                            continue;
                        }
                    };
                    connect(&client, &server, &mut tls, kx, suite);

                    group.bench_function(BenchmarkId::new(name, &case), |b| {
                        b.iter_custom(|iters| {
                            let mut total = Duration::ZERO;
                            for _ in 0..iters {
                                let hs = handshake(&client, &server, &mut tls);
                                total += match side {
                                    "client" => hs.client_time,
                                    _ => hs.server_time,
                                };
                            }
                            total
                        });
                    });
                }
            }
        }
        group.finish();
    }
}

// Sending is the server's encryption of one record. Receiving is the client's
// read, decryption and copy.
fn bulk(c: &mut Criterion) {
    let identity = Identity::generate("ecdsa-p256", &rcgen::PKCS_ECDSA_P256_SHA256);
    let ours = rustls_rustcrypto::default_provider();
    let kx = NamedGroup::X25519;
    let record = [0x5a_u8; RECORD_LEN];
    let mut tls = vec![0u8; 262_144];

    for direction in ["send", "recv"] {
        let mut group = c.benchmark_group(format!("tls13-bulk-{direction}"));
        group.throughput(Throughput::Bytes(RECORD_LEN as u64));
        for suite in tls13_suites(&ours) {
            let case = format!("{suite:?}");
            for (name, provider) in providers() {
                let (client, server) = match configs(provider, &identity, kx, suite) {
                    Ok(configs) => configs,
                    Err(reason) => {
                        eprintln!("skipped {name}/{case}: {reason}");
                        continue;
                    }
                };
                let mut hs = connect(&client, &server, &mut tls, kx, suite);
                hs.client.set_buffer_limit(None);
                hs.server.set_buffer_limit(None);

                group.bench_function(BenchmarkId::new(name, &case), |b| {
                    b.iter_custom(|iters| {
                        let mut send_time = Duration::ZERO;
                        let mut recv_time = Duration::ZERO;
                        for _ in 0..iters {
                            time(&mut send_time, || {
                                hs.server.writer().write_all(&record).unwrap();
                            });
                            recv_time += transfer(
                                &mut tls,
                                &mut hs.server,
                                &mut hs.client,
                                Some(RECORD_LEN),
                            );
                        }
                        match direction {
                            "send" => send_time,
                            _ => recv_time,
                        }
                    });
                });
            }
        }
        group.finish();
    }
}

criterion_group!(benches, handshakes, bulk);
criterion_main!(benches);
