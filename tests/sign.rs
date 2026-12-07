#![cfg(feature = "std")]

use std::sync::Arc;

use rcgen::{KeyPair, SignatureAlgorithm};
use rustls::SignatureScheme;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::SigningKey;

const MESSAGE: &[u8] = b"an example TLS 1.3 CertificateVerify content";

const KEY_TYPES: &[(&SignatureAlgorithm, SignatureScheme)] = &[
    (
        &rcgen::PKCS_ECDSA_P256_SHA256,
        SignatureScheme::ECDSA_NISTP256_SHA256,
    ),
    (
        &rcgen::PKCS_ECDSA_P384_SHA384,
        SignatureScheme::ECDSA_NISTP384_SHA384,
    ),
    (
        &rcgen::PKCS_ECDSA_P521_SHA512,
        SignatureScheme::ECDSA_NISTP521_SHA512,
    ),
    (&rcgen::PKCS_ED25519, SignatureScheme::ED25519),
    (&rcgen::PKCS_RSA_SHA256, SignatureScheme::RSA_PSS_SHA256),
    (&rcgen::PKCS_RSA_SHA256, SignatureScheme::RSA_PSS_SHA384),
    (&rcgen::PKCS_RSA_SHA256, SignatureScheme::RSA_PSS_SHA512),
    (&rcgen::PKCS_RSA_SHA256, SignatureScheme::RSA_PKCS1_SHA256),
    (&rcgen::PKCS_RSA_SHA256, SignatureScheme::RSA_PKCS1_SHA384),
    (&rcgen::PKCS_RSA_SHA256, SignatureScheme::RSA_PKCS1_SHA512),
    #[cfg(feature = "ml-dsa")]
    (&rcgen::PKCS_ML_DSA_44, SignatureScheme::ML_DSA_44),
    #[cfg(feature = "ml-dsa")]
    (&rcgen::PKCS_ML_DSA_65, SignatureScheme::ML_DSA_65),
    #[cfg(feature = "ml-dsa")]
    (&rcgen::PKCS_ML_DSA_87, SignatureScheme::ML_DSA_87),
];

fn load(provider: &CryptoProvider, key: &KeyPair) -> Arc<dyn SigningKey> {
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    provider.key_provider.load_private_key(der).unwrap()
}

#[test]
fn every_key_type_reports_the_public_key_aws_lc_rs_reports() {
    for (algorithm, scheme) in KEY_TYPES {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let ours = load(&rustls_rustcrypto::default_provider(), &key);
        let theirs = load(&aws_lc_rs::default_provider(), &key);

        assert!(ours.public_key().is_some(), "{scheme:?}");
        assert_eq!(ours.public_key(), theirs.public_key(), "{scheme:?}");
        assert_eq!(ours.algorithm(), theirs.algorithm(), "{scheme:?}");
    }
}

#[test]
fn every_key_type_signs_what_aws_lc_rs_verifies() {
    for (algorithm, scheme) in KEY_TYPES {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let ours = load(&rustls_rustcrypto::default_provider(), &key);
        let signature = ours
            .choose_scheme(&[*scheme])
            .unwrap()
            .sign(MESSAGE)
            .unwrap();

        let provider = aws_lc_rs::default_provider();
        let mut mapping = provider.signature_verification_algorithms.mapping.iter();
        let (_, verifiers) = mapping.find(|(candidate, _)| candidate == scheme).unwrap();
        let public_key = key.public_key_raw();
        let is_valid = |message| {
            let mut verifiers = verifiers.iter();
            verifiers.any(|v| v.verify_signature(public_key, message, &signature).is_ok())
        };

        assert!(is_valid(MESSAGE), "{scheme:?}");
        assert!(!is_valid(&MESSAGE[1..]), "{scheme:?}");
    }
}

#[test]
fn unsupported_private_key_error_is_the_one_of_aws_lc_rs() {
    let load = |provider: CryptoProvider| {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0x30, 0x00]));
        provider.key_provider.load_private_key(der).err()
    };

    assert_eq!(
        load(rustls_rustcrypto::default_provider()),
        load(aws_lc_rs::default_provider())
    );
}
