#![cfg(feature = "ml-dsa")]

use rcgen::{KeyPair, SignatureAlgorithm, SigningKey};
use rustls::SignatureScheme;
use rustls::pki_types::SignatureVerificationAlgorithm;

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

fn find_verifier(scheme: SignatureScheme) -> &'static dyn SignatureVerificationAlgorithm {
    let algorithms = rustls_rustcrypto::provider().signature_verification_algorithms;
    let (_, verifiers) = algorithms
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
        let outcome =
            find_verifier(scheme).verify_signature(&signed.public_key, MESSAGE, &signed.signature);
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

        let verifier = find_verifier(scheme);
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
            let outcome = find_verifier(*scheme).verify_signature(
                &signed.public_key,
                MESSAGE,
                &signed.signature,
            );
            assert!(outcome.is_err(), "{signed_with:?} as {scheme:?}");
        }
    }
}
