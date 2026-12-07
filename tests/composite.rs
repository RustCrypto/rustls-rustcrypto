#![cfg(all(feature = "ml-dsa", feature = "std"))]

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SignatureVerificationAlgorithm,
    UnixTime,
};
use rustls::sign::SigningKey;
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, DigitallySignedStruct, Error, ServerConfig,
    ServerConnection, SideData, SignatureScheme,
};
use rustls_rustcrypto::composite::MLDSA65_ED25519_SHA512;

const MESSAGE: &str = include_str!("data/rfc10073/message.hex");
const PUBLIC_KEY: &str = include_str!("data/rfc10073/public-key.hex");
const PRIVATE_KEY_PKCS8: &str = include_str!("data/rfc10073/private-key-pkcs8.hex");
const CERTIFICATE: &str = include_str!("data/rfc10073/certificate.hex");
const SIGNATURE: &str = include_str!("data/rfc10073/signature.hex");
const SIGNATURE_WITH_CONTEXT: &str = include_str!("data/rfc10073/signature-with-context.hex");

const ML_DSA_PUBLIC_KEY_LEN: usize = 1952;
const ML_DSA_SIGNATURE_LEN: usize = 3309;

fn decode_hex(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn find_verifier() -> &'static dyn SignatureVerificationAlgorithm {
    let (_, verifiers) = rustls_rustcrypto::default_provider()
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(candidate, _)| *candidate == MLDSA65_ED25519_SHA512)
        .unwrap();
    verifiers[0]
}

fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    find_verifier()
        .verify_signature(public_key, message, signature)
        .is_ok()
}

fn setup_signing_key() -> Arc<dyn SigningKey> {
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode_hex(PRIVATE_KEY_PKCS8)));
    rustls_rustcrypto::default_provider()
        .key_provider
        .load_private_key(der)
        .unwrap()
}

fn sign(key: &dyn SigningKey, message: &[u8]) -> Vec<u8> {
    key.choose_scheme(&[MLDSA65_ED25519_SHA512])
        .unwrap()
        .sign(message)
        .unwrap()
}

#[test]
fn composite_verifies_the_rfc_10073_signature() {
    let is_valid = verify(
        &decode_hex(PUBLIC_KEY),
        &decode_hex(MESSAGE),
        &decode_hex(SIGNATURE),
    );

    assert!(is_valid);
}

#[test]
fn composite_refuses_the_rfc_10073_signature_with_a_context() {
    let is_valid = verify(
        &decode_hex(PUBLIC_KEY),
        &decode_hex(MESSAGE),
        &decode_hex(SIGNATURE_WITH_CONTEXT),
    );

    assert!(!is_valid);
}

#[test]
fn composite_refuses_a_change_in_either_component() {
    let (public_key, message) = (decode_hex(PUBLIC_KEY), decode_hex(MESSAGE));
    let signature = decode_hex(SIGNATURE);

    for position in [
        0,
        ML_DSA_SIGNATURE_LEN - 1,
        ML_DSA_SIGNATURE_LEN,
        signature.len() - 1,
    ] {
        let mut changed = signature.clone();
        changed[position] ^= 1;
        assert!(!verify(&public_key, &message, &changed), "{position}");
    }
}

#[test]
fn composite_refuses_a_changed_message_or_a_truncated_input() {
    let (public_key, message) = (decode_hex(PUBLIC_KEY), decode_hex(MESSAGE));
    let signature = decode_hex(SIGNATURE);

    assert!(!verify(&public_key, &message[1..], &signature));
    assert!(!verify(&public_key[1..], &message, &signature));
    assert!(!verify(&public_key, &message, &signature[1..]));
    assert!(!verify(
        &public_key[..ML_DSA_PUBLIC_KEY_LEN],
        &message,
        &signature
    ));
    assert!(!verify(
        &public_key,
        &message,
        &signature[..ML_DSA_SIGNATURE_LEN]
    ));
}

#[test]
fn composite_key_from_the_rfc_10073_pkcs8_has_its_public_key() {
    let key = setup_signing_key();
    let spki = key.public_key().unwrap();

    assert!(spki.ends_with(&decode_hex(PUBLIC_KEY)));
    assert_eq!(spki.len(), 1984 + 21);
}

#[test]
fn composite_key_from_the_rfc_10073_pkcs8_signs_for_its_public_key() {
    let (public_key, message) = (decode_hex(PUBLIC_KEY), decode_hex(MESSAGE));
    let signature = sign(setup_signing_key().as_ref(), &message);

    assert_eq!(signature.len(), ML_DSA_SIGNATURE_LEN + 64);
    assert!(verify(&public_key, &message, &signature));
}

#[test]
fn composite_signatures_of_one_message_differ_in_the_ml_dsa_part_only() {
    let (key, message) = (setup_signing_key(), decode_hex(MESSAGE));
    let (first, second) = (sign(key.as_ref(), &message), sign(key.as_ref(), &message));

    assert_ne!(
        first[..ML_DSA_SIGNATURE_LEN],
        second[..ML_DSA_SIGNATURE_LEN]
    );
    assert_eq!(
        first[ML_DSA_SIGNATURE_LEN..],
        second[ML_DSA_SIGNATURE_LEN..]
    );
}

#[test]
fn composite_key_signs_for_its_own_scheme_only() {
    let key = setup_signing_key();

    assert!(
        key.choose_scheme(&[rustls::SignatureScheme::ML_DSA_65])
            .is_none()
    );
    assert!(
        key.choose_scheme(&[rustls::SignatureScheme::ED25519])
            .is_none()
    );
}

#[derive(Debug)]
struct PinnedCertificateVerifier {
    provider: Arc<CryptoProvider>,
    certificate: CertificateDer<'static>,
    scheme: Mutex<Option<SignatureScheme>>,
}

impl ServerCertVerifier for PinnedCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if *end_entity == self.certificate {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General("another certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        let valid = verify_tls13_signature(message, cert, dss, algorithms)?;
        *self.scheme.lock().unwrap() = Some(dss.scheme);
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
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

fn handshake(server_key: Vec<u8>) -> Result<SignatureScheme, Error> {
    let provider = Arc::new(rustls_rustcrypto::default_provider());
    let certificate = CertificateDer::from(decode_hex(CERTIFICATE));
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key)),
        )?;
    let verifier = Arc::new(PinnedCertificateVerifier {
        provider: provider.clone(),
        certificate,
        scheme: Mutex::new(None),
    });
    let client = ClientConfig::builder_with_provider(provider)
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

    let scheme = verifier.scheme.lock().unwrap().unwrap();
    Ok(scheme)
}

#[test]
fn tls13_handshake_authenticates_with_the_rfc_10073_certificate() {
    let scheme = handshake(decode_hex(PRIVATE_KEY_PKCS8));

    assert_eq!(scheme, Ok(MLDSA65_ED25519_SHA512));
}

#[test]
fn tls13_handshake_fails_with_a_key_the_certificate_does_not_hold() {
    let mut key = decode_hex(PRIVATE_KEY_PKCS8);
    let last = key.len() - 1;
    key[last] ^= 1;

    assert!(handshake(key).is_err());
}
