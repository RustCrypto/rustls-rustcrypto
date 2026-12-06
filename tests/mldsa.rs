#![cfg(feature = "ml-dsa")]

use std::sync::Arc;

use rcgen::{KeyPair, SignatureAlgorithm, SigningKey};
use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, SignatureVerificationAlgorithm};

const MESSAGE: &[u8] = b"an example TLS 1.3 CertificateVerify content";

const PARAMETER_SETS: [(SignatureScheme, &SignatureAlgorithm); 3] = [
    (SignatureScheme::ML_DSA_44, &rcgen::PKCS_ML_DSA_44),
    (SignatureScheme::ML_DSA_65, &rcgen::PKCS_ML_DSA_65),
    (SignatureScheme::ML_DSA_87, &rcgen::PKCS_ML_DSA_87),
];

struct SignedMessage {
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

fn setup_signed_message(alg: &'static SignatureAlgorithm) -> SignedMessage {
    let key = KeyPair::generate_for(alg).unwrap();
    SignedMessage {
        public_key: key.public_key_raw().to_vec(),
        signature: key.sign(MESSAGE).unwrap(),
    }
}

fn setup_signing_key(
    alg: &'static SignatureAlgorithm,
) -> (KeyPair, Arc<dyn rustls::sign::SigningKey>) {
    let key = KeyPair::generate_for(alg).unwrap();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let ours = rustls_rustcrypto::provider()
        .key_provider
        .load_private_key(der)
        .unwrap();
    (key, ours)
}

fn find_verifier(
    provider: CryptoProvider,
    scheme: SignatureScheme,
) -> &'static dyn SignatureVerificationAlgorithm {
    let (_, verifiers) = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(candidate, _)| *candidate == scheme)
        .unwrap();
    verifiers[0]
}

#[test]
fn ml_dsa_verifies_aws_lc_rs_signatures() {
    for (scheme, alg) in PARAMETER_SETS {
        let signed = setup_signed_message(alg);
        let outcome = find_verifier(rustls_rustcrypto::provider(), scheme).verify_signature(
            &signed.public_key,
            MESSAGE,
            &signed.signature,
        );
        assert!(outcome.is_ok(), "{scheme:?}");
    }
}

#[test]
fn ml_dsa_refuses_a_tampered_signature_or_message() {
    for (scheme, alg) in PARAMETER_SETS {
        let signed = setup_signed_message(alg);
        let mut signature = signed.signature.clone();
        signature[0] ^= 1;
        let mut message = MESSAGE.to_vec();
        message[0] ^= 1;

        let verifier = find_verifier(rustls_rustcrypto::provider(), scheme);
        let tampered_signature = verifier.verify_signature(&signed.public_key, MESSAGE, &signature);
        let tampered_message =
            verifier.verify_signature(&signed.public_key, &message, &signed.signature);
        assert!(tampered_signature.is_err(), "{scheme:?}");
        assert!(tampered_message.is_err(), "{scheme:?}");
    }
}

#[test]
fn ml_dsa_refuses_a_signature_under_another_parameter_set() {
    for (signed_with, alg) in PARAMETER_SETS {
        let signed = setup_signed_message(alg);
        for (scheme, _) in PARAMETER_SETS
            .iter()
            .filter(|(scheme, _)| *scheme != signed_with)
        {
            let outcome = find_verifier(rustls_rustcrypto::provider(), *scheme).verify_signature(
                &signed.public_key,
                MESSAGE,
                &signed.signature,
            );
            assert!(outcome.is_err(), "{signed_with:?} as {scheme:?}");
        }
    }
}

#[test]
fn ml_dsa_keys_from_pkcs8_sign_for_aws_lc_rs() {
    for (scheme, alg) in PARAMETER_SETS {
        let (key, ours) = setup_signing_key(alg);
        let signer = ours.choose_scheme(&[scheme]).unwrap();
        let signature = signer.sign(MESSAGE).unwrap();

        assert_eq!(signer.scheme(), scheme);
        let verifier = find_verifier(aws_lc_rs::default_provider(), scheme);
        let outcome = verifier.verify_signature(key.public_key_raw(), MESSAGE, &signature);
        assert!(outcome.is_ok(), "{scheme:?}");
    }
}

#[test]
fn ml_dsa_key_signs_for_its_own_parameter_set_only() {
    for (scheme, alg) in PARAMETER_SETS {
        let (_, ours) = setup_signing_key(alg);
        let mut others: Vec<_> = PARAMETER_SETS
            .iter()
            .map(|(other, _)| *other)
            .filter(|other| *other != scheme)
            .collect();
        others.push(SignatureScheme::ED25519);

        assert!(ours.choose_scheme(&others).is_none(), "{scheme:?}");
    }
}

#[test]
fn ml_dsa_signatures_of_one_message_differ() {
    let (_, ours) = setup_signing_key(&rcgen::PKCS_ML_DSA_65);
    let signer = ours.choose_scheme(&[SignatureScheme::ML_DSA_65]).unwrap();

    assert_ne!(signer.sign(MESSAGE).unwrap(), signer.sign(MESSAGE).unwrap());
}
