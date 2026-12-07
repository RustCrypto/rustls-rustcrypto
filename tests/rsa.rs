use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::EncodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rustls::SignatureScheme;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::Sha256;

const MESSAGE: &[u8] = b"an example TLS 1.3 CertificateVerify content";

fn setup_key(bits: usize) -> rsa::PrivateKey {
    rsa::PrivateKey::new(&mut getrandom::SysRng, bits).unwrap()
}

fn verify(key: &rsa::PrivateKey) -> bool {
    let signature = SigningKey::<Sha256>::new(key.clone()).sign(MESSAGE);
    let public_key = key.to_public_key().to_pkcs1_der().unwrap();
    let provider = rustls_rustcrypto::default_provider();
    let (_, algorithms) = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::RSA_PKCS1_SHA256)
        .unwrap();
    algorithms[0]
        .verify_signature(public_key.as_bytes(), MESSAGE, &signature.to_bytes())
        .is_ok()
}

fn load(key: &rsa::PrivateKey) -> bool {
    let der = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
    rustls_rustcrypto::default_provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
        .is_ok()
}

#[test]
fn rsa_verification_refuses_a_modulus_below_2048_bits() {
    assert!(verify(&setup_key(2048)));
    assert!(!verify(&setup_key(2040)));
    assert!(!verify(&setup_key(1024)));
}

#[test]
fn rsa_key_loading_refuses_a_modulus_below_2048_bits() {
    assert!(load(&setup_key(2048)));
    assert!(!load(&setup_key(2040)));
    assert!(!load(&setup_key(1024)));
}

#[test]
fn rsa_3072_algorithm_refuses_a_2048_bit_modulus() {
    use rsa::signature::{SignatureEncoding, Signer};
    use rustls_rustcrypto::webpki_algs::{RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_3072_8192_SHA384};

    let verify = |bits, algorithm: &dyn rustls::pki_types::SignatureVerificationAlgorithm| {
        let key = setup_key(bits);
        let signature = SigningKey::<sha2::Sha384>::new(key.clone()).sign(MESSAGE);
        let public_key = key.to_public_key().to_pkcs1_der().unwrap();
        algorithm
            .verify_signature(public_key.as_bytes(), MESSAGE, &signature.to_bytes())
            .is_ok()
    };

    assert!(verify(2048, RSA_PKCS1_2048_8192_SHA384));
    assert!(!verify(2048, RSA_PKCS1_3072_8192_SHA384));
    assert!(verify(3072, RSA_PKCS1_3072_8192_SHA384));
}
