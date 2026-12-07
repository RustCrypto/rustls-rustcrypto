#![cfg(feature = "ml-dsa")]

use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls_rustcrypto::composite::MLDSA65_ED25519_SHA512;

const MESSAGE: &str = include_str!("data/rfc10073/message.hex");
const PUBLIC_KEY: &str = include_str!("data/rfc10073/public-key.hex");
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
    let (_, verifiers) = rustls_rustcrypto::provider()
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
