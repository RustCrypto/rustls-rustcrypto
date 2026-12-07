use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{AlgorithmIdentifier, SignatureVerificationAlgorithm, alg_id};
use serde_json::Value;

const MESSAGE: &[u8] = b"an example TLS 1.3 CertificateVerify content";

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn find_verifier(
    provider: &CryptoProvider,
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
) -> &'static dyn SignatureVerificationAlgorithm {
    let mut algorithms = provider.signature_verification_algorithms.all.iter();
    let found = algorithms.find(|algorithm| {
        algorithm.public_key_alg_id() == public_key && algorithm.signature_alg_id() == signature
    });
    *found.unwrap()
}

fn count_wycheproof(
    file: &str,
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
) -> (usize, usize) {
    let ours = find_verifier(
        &rustls_rustcrypto::default_provider(),
        public_key,
        signature,
    );
    let vectors: Value = serde_json::from_str(file).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for group in vectors["testGroups"].as_array().unwrap() {
        let key = decode_hex(group["publicKey"]["uncompressed"].as_str().unwrap());
        for test in group["tests"].as_array().unwrap() {
            let message = decode_hex(test["msg"].as_str().unwrap());
            let signature = decode_hex(test["sig"].as_str().unwrap());
            let is_valid = ours.verify_signature(&key, &message, &signature).is_ok();
            match test["result"].as_str().unwrap() {
                "valid" => {
                    assert!(is_valid, "{}", test["tcId"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(!is_valid, "{}", test["tcId"]);
                    invalid += 1;
                }
                other => panic!("{other}"),
            }
        }
    }
    (valid, invalid)
}

#[test]
fn ecdsa_p256_follows_the_wycheproof_vectors() {
    let sha256 = include_str!("data/wycheproof/ecdsa_secp256r1_sha256_test.json");
    let sha512 = include_str!("data/wycheproof/ecdsa_secp256r1_sha512_test.json");
    let key = alg_id::ECDSA_P256;

    assert_eq!(
        count_wycheproof(sha256, key, alg_id::ECDSA_SHA256),
        (170, 301)
    );
    assert_eq!(
        count_wycheproof(sha512, key, alg_id::ECDSA_SHA512),
        (239, 302)
    );
}

#[test]
fn ecdsa_p384_follows_the_wycheproof_vectors() {
    let sha256 = include_str!("data/wycheproof/ecdsa_secp384r1_sha256_test.json");
    let sha384 = include_str!("data/wycheproof/ecdsa_secp384r1_sha384_test.json");
    let sha512 = include_str!("data/wycheproof/ecdsa_secp384r1_sha512_test.json");
    let key = alg_id::ECDSA_P384;

    assert_eq!(
        count_wycheproof(sha256, key, alg_id::ECDSA_SHA256),
        (158, 301)
    );
    assert_eq!(
        count_wycheproof(sha384, key, alg_id::ECDSA_SHA384),
        (190, 301)
    );
    assert_eq!(
        count_wycheproof(sha512, key, alg_id::ECDSA_SHA512),
        (227, 302)
    );
}

#[test]
fn ecdsa_p521_follows_the_wycheproof_vectors() {
    let sha512 = include_str!("data/wycheproof/ecdsa_secp521r1_sha512_test.json");

    assert_eq!(
        count_wycheproof(sha512, alg_id::ECDSA_P521, alg_id::ECDSA_SHA512),
        (228, 301)
    );
}

#[test]
fn ecdsa_p521_with_a_shorter_digest_agrees_with_aws_lc_rs() {
    use p521::ecdsa::signature::DigestSigner;
    use sha2::Digest;

    let mut scalar = [7; 66];
    scalar[0] = 0;
    let key = p521::ecdsa::SigningKey::from_slice(&scalar).unwrap();
    let public_key = p521::ecdsa::VerifyingKey::from(&key).to_sec1_bytes();
    let sha256: p521::ecdsa::Signature =
        key.sign_digest(|digest: &mut sha2::Sha256| digest.update(MESSAGE));
    let sha384: p521::ecdsa::Signature =
        key.sign_digest(|digest: &mut sha2::Sha384| digest.update(MESSAGE));
    let signatures = [
        (alg_id::ECDSA_SHA256, sha256.to_der()),
        (alg_id::ECDSA_SHA384, sha384.to_der()),
    ];

    for (hash, signature) in signatures {
        for provider in [
            rustls_rustcrypto::default_provider(),
            aws_lc_rs::default_provider(),
        ] {
            let verifier = find_verifier(&provider, alg_id::ECDSA_P521, hash);
            let verify =
                |message| verifier.verify_signature(&public_key, message, signature.as_bytes());
            assert!(verify(MESSAGE).is_ok());
            assert!(verify(&MESSAGE[1..]).is_err());
        }
    }
}
