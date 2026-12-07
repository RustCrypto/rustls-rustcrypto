#![cfg(feature = "std")]

use std::sync::{Arc, Mutex};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SignatureAlgorithm};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, DigitallySignedStruct, Error, HandshakeKind,
    NamedGroup, RootCertStore, ServerConfig, ServerConnection, SideData, SignatureScheme,
};

struct Identity {
    root: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn setup_identity(alg: &'static SignatureAlgorithm) -> Identity {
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
    Identity {
        root: root.der().clone(),
        chain: vec![leaf.der().clone()],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    scheme: Mutex<Option<SignatureScheme>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let valid = self.inner.verify_tls13_signature(message, cert, dss)?;
        *self.scheme.lock().unwrap() = Some(dss.scheme);
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug, PartialEq)]
struct Outcome {
    group: NamedGroup,
    scheme: SignatureScheme,
    kind: HandshakeKind,
}

fn transfer<L: SideData, R: SideData>(
    from: &mut ConnectionCommon<L>,
    to: &mut ConnectionCommon<R>,
) -> Result<(), Error> {
    let mut tls = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut tls).unwrap();
    }
    let mut pending = tls.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending).unwrap();
        to.process_new_packets()?;
    }
    Ok(())
}

fn retain_groups(mut provider: CryptoProvider, groups: &[NamedGroup]) -> CryptoProvider {
    provider
        .kx_groups
        .retain(|group| groups.contains(&group.name()));
    provider
}

fn handshake(
    client: CryptoProvider,
    server: CryptoProvider,
    identity: &Identity,
) -> Result<Outcome, Error> {
    let server = ServerConfig::builder_with_provider(Arc::new(server))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            identity.chain.clone(),
            PrivateKeyDer::Pkcs8(identity.key.clone_key()),
        )?;

    let client = Arc::new(client);
    let mut roots = RootCertStore::empty();
    roots.add(identity.root.clone())?;
    let verifier = Arc::new(RecordingVerifier {
        inner: WebPkiServerVerifier::builder_with_provider(Arc::new(roots), client.clone())
            .build()
            .unwrap(),
        scheme: Mutex::new(None),
    });
    let client = ClientConfig::builder_with_provider(client)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();

    let name = ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    for _ in 0..3 {
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());

    Ok(Outcome {
        group: client.negotiated_key_exchange_group().unwrap().name(),
        scheme: verifier.scheme.lock().unwrap().unwrap(),
        kind: client.handshake_kind().unwrap(),
    })
}

fn assert_negotiates(client: CryptoProvider, server: CryptoProvider, group: NamedGroup) {
    let identity = setup_identity(&rcgen::PKCS_ECDSA_P256_SHA256);
    let outcome = handshake(client, server, &identity);
    assert_eq!(
        outcome,
        Ok(Outcome {
            group,
            scheme: SignatureScheme::ECDSA_NISTP256_SHA256,
            kind: HandshakeKind::Full,
        })
    );
}

#[test]
fn our_client_negotiates_x25519_with_an_aws_lc_rs_server() {
    let client = retain_groups(rustls_rustcrypto::default_provider(), &[NamedGroup::X25519]);
    assert_negotiates(client, aws_lc_rs::default_provider(), NamedGroup::X25519);
}

#[test]
fn our_server_negotiates_x25519_with_an_aws_lc_rs_client() {
    let client = retain_groups(aws_lc_rs::default_provider(), &[NamedGroup::X25519]);
    assert_negotiates(
        client,
        rustls_rustcrypto::default_provider(),
        NamedGroup::X25519,
    );
}

#[cfg(feature = "ml-kem")]
#[test]
fn our_client_negotiates_x25519mlkem768_with_an_aws_lc_rs_server() {
    let client = retain_groups(
        rustls_rustcrypto::default_provider(),
        &[NamedGroup::X25519MLKEM768],
    );
    let group = NamedGroup::X25519MLKEM768;
    assert_negotiates(client, aws_lc_rs::default_provider(), group);
}

#[cfg(feature = "ml-kem")]
#[test]
fn our_server_negotiates_x25519mlkem768_with_an_aws_lc_rs_client() {
    let client = retain_groups(aws_lc_rs::default_provider(), &[NamedGroup::X25519MLKEM768]);
    let group = NamedGroup::X25519MLKEM768;
    assert_negotiates(client, rustls_rustcrypto::default_provider(), group);
}

#[cfg(feature = "ml-kem")]
#[test]
fn default_providers_negotiate_x25519mlkem768_in_both_directions() {
    let group = NamedGroup::X25519MLKEM768;
    assert_negotiates(
        rustls_rustcrypto::default_provider(),
        aws_lc_rs::default_provider(),
        group,
    );
    assert_negotiates(
        aws_lc_rs::default_provider(),
        rustls_rustcrypto::default_provider(),
        group,
    );
}

#[cfg(feature = "ml-kem")]
#[test]
fn our_client_gets_x25519_without_a_retry_from_a_server_lacking_the_hybrid() {
    let server = retain_groups(aws_lc_rs::default_provider(), &[NamedGroup::X25519]);
    assert_negotiates(
        rustls_rustcrypto::default_provider(),
        server,
        NamedGroup::X25519,
    );
}

#[cfg(feature = "ml-dsa")]
const ML_DSA: [(SignatureScheme, &SignatureAlgorithm); 3] = [
    (SignatureScheme::ML_DSA_44, &rcgen::PKCS_ML_DSA_44),
    (SignatureScheme::ML_DSA_65, &rcgen::PKCS_ML_DSA_65),
    (SignatureScheme::ML_DSA_87, &rcgen::PKCS_ML_DSA_87),
];

#[cfg(feature = "ml-dsa")]
#[test]
fn our_client_verifies_ml_dsa_certificates_of_an_aws_lc_rs_server() {
    for (scheme, alg) in ML_DSA {
        let identity = setup_identity(alg);
        let client = rustls_rustcrypto::default_provider();
        let outcome = handshake(client, aws_lc_rs::default_provider(), &identity).unwrap();
        assert_eq!(outcome.scheme, scheme);
    }
}

#[cfg(feature = "ml-dsa")]
#[test]
fn our_server_signs_with_ml_dsa_certificates_for_an_aws_lc_rs_client() {
    for (scheme, alg) in ML_DSA {
        let identity = setup_identity(alg);
        let server = rustls_rustcrypto::default_provider();
        let outcome = handshake(aws_lc_rs::default_provider(), server, &identity).unwrap();
        assert_eq!(outcome.scheme, scheme);
    }
}

fn setup_ours_with_every_group(group: NamedGroup) -> CryptoProvider {
    let provider = CryptoProvider {
        kx_groups: rustls_rustcrypto::ALL_KX_GROUPS.to_vec(),
        ..rustls_rustcrypto::default_provider()
    };
    retain_groups(provider, &[group])
}

fn setup_aws_lc_rs_with_every_group(group: NamedGroup) -> CryptoProvider {
    let provider = CryptoProvider {
        kx_groups: aws_lc_rs::ALL_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    retain_groups(provider, &[group])
}

#[cfg(feature = "ml-kem")]
#[test]
fn every_group_of_ours_is_one_of_aws_lc_rs() {
    let names = |groups: &[&'static dyn rustls::crypto::SupportedKxGroup]| -> Vec<NamedGroup> {
        groups.iter().map(|group| group.name()).collect()
    };

    assert_eq!(
        names(rustls_rustcrypto::ALL_KX_GROUPS),
        names(aws_lc_rs::ALL_KX_GROUPS)
    );
}

#[test]
fn our_client_negotiates_every_group_with_an_aws_lc_rs_server() {
    for group in rustls_rustcrypto::ALL_KX_GROUPS {
        let group = group.name();
        let client = setup_ours_with_every_group(group);
        assert_negotiates(client, setup_aws_lc_rs_with_every_group(group), group);
    }
}

#[test]
fn our_server_negotiates_every_group_with_an_aws_lc_rs_client() {
    for group in rustls_rustcrypto::ALL_KX_GROUPS {
        let group = group.name();
        let client = setup_aws_lc_rs_with_every_group(group);
        assert_negotiates(client, setup_ours_with_every_group(group), group);
    }
}

#[test]
fn our_client_and_server_negotiate_every_group() {
    for group in rustls_rustcrypto::ALL_KX_GROUPS {
        let group = group.name();
        let client = setup_ours_with_every_group(group);
        assert_negotiates(client, setup_ours_with_every_group(group), group);
    }
}
