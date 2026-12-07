use rustls::crypto::{CryptoProvider, aws_lc_rs, ring};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CipherSuite, NamedGroup, SignatureScheme, SupportedCipherSuite};

fn cipher_suites(provider: &CryptoProvider) -> Vec<CipherSuite> {
    provider
        .cipher_suites
        .iter()
        .map(|suite| suite.suite())
        .collect()
}

fn confidentiality_limits(provider: &CryptoProvider) -> Vec<(CipherSuite, u64)> {
    let mut limits: Vec<_> = provider
        .cipher_suites
        .iter()
        .map(|suite| match suite {
            #[cfg(feature = "tls12")]
            SupportedCipherSuite::Tls12(suite) => suite.common.confidentiality_limit,
            SupportedCipherSuite::Tls13(suite) => suite.common.confidentiality_limit,
        })
        .zip(cipher_suites(provider))
        .map(|(limit, suite)| (suite, limit))
        .collect();
    limits.sort_by_key(|(suite, _)| u16::from(*suite));
    limits
}

fn kx_groups(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

#[test]
fn confidentiality_limits_match_aws_lc_rs() {
    let ours = confidentiality_limits(&rustls_rustcrypto::default_provider());
    let mut theirs = confidentiality_limits(&aws_lc_rs::default_provider());
    theirs.retain(|(suite, _)| ours.iter().any(|(ours, _)| ours == suite));

    assert_eq!(ours, theirs);
}

#[test]
fn cipher_suites_follow_the_aws_lc_rs_order() {
    let mut expected = vec![
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    if cfg!(feature = "tls12") {
        expected.extend([
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]);
    }

    assert_eq!(
        cipher_suites(&rustls_rustcrypto::default_provider()),
        expected
    );
}

#[test]
fn first_tls13_suite_takes_a_256_bit_key() {
    let provider = rustls_rustcrypto::default_provider();
    let first = provider
        .cipher_suites
        .iter()
        .find_map(|suite| suite.tls13())
        .unwrap();

    assert_eq!(first.aead_alg.key_len(), 32);
}

#[test]
fn kx_groups_follow_the_aws_lc_rs_order() {
    let mut expected = vec![
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ];
    if cfg!(feature = "ml-kem") {
        expected.insert(0, NamedGroup::X25519MLKEM768);
    }

    assert_eq!(kx_groups(&rustls_rustcrypto::default_provider()), expected);
}

#[cfg(feature = "ml-kem")]
#[test]
fn kx_groups_match_the_aws_lc_rs_provider() {
    assert_eq!(
        kx_groups(&rustls_rustcrypto::default_provider()),
        kx_groups(&rustls::crypto::aws_lc_rs::default_provider())
    );
}

#[test]
fn verification_schemes_follow_the_aws_lc_rs_order() {
    let provider = rustls_rustcrypto::default_provider();
    #[cfg_attr(not(feature = "ml-dsa"), allow(unused_mut))]
    let mut expected = vec![
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA256,
    ];
    #[cfg(feature = "ml-dsa")]
    expected.extend([
        SignatureScheme::ML_DSA_44,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_87,
        rustls_rustcrypto::composite::MLDSA65_ED25519_SHA512,
    ]);

    assert_eq!(
        provider
            .signature_verification_algorithms
            .supported_schemes(),
        expected
    );
}

#[cfg(feature = "ml-dsa")]
fn algorithm_ids(provider: &CryptoProvider) -> Vec<(Vec<u8>, Vec<u8>)> {
    let algorithms = provider.signature_verification_algorithms.all.iter();
    algorithms
        .map(|algorithm| {
            (
                algorithm.public_key_alg_id().as_ref().to_vec(),
                algorithm.signature_alg_id().as_ref().to_vec(),
            )
        })
        .collect()
}

#[cfg(feature = "ml-dsa")]
#[test]
fn verification_schemes_match_the_aws_lc_rs_provider_except_the_composite() {
    let ours = rustls_rustcrypto::default_provider();
    let mut theirs = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .supported_schemes();
    theirs.push(rustls_rustcrypto::composite::MLDSA65_ED25519_SHA512);

    assert_eq!(
        ours.signature_verification_algorithms.supported_schemes(),
        theirs
    );
}

#[cfg(feature = "ml-dsa")]
#[test]
fn verification_algorithms_match_the_aws_lc_rs_provider_except_the_composite() {
    let mut ours = algorithm_ids(&rustls_rustcrypto::default_provider());
    let composite = ours.pop();
    let theirs = algorithm_ids(&aws_lc_rs::default_provider());

    assert_eq!(ours, theirs);
    assert!(composite.is_some_and(|ids| !theirs.contains(&ids)));
}

#[test]
fn cipher_suites_match_the_ring_provider() {
    let ours = rustls_rustcrypto::default_provider();
    let theirs = ring::default_provider();

    assert_eq!(cipher_suites(&ours), cipher_suites(&theirs));
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_signature_schemes_match_the_ring_provider() {
    let ours = rustls_rustcrypto::default_provider();
    let theirs = ring::default_provider();

    for (ours, theirs) in ours.cipher_suites.iter().zip(&theirs.cipher_suites) {
        if let (
            rustls::SupportedCipherSuite::Tls12(ours),
            rustls::SupportedCipherSuite::Tls12(theirs),
        ) = (ours, theirs)
        {
            assert_eq!(ours.sign, theirs.sign, "{:?}", ours.common.suite);
        }
    }
}

#[test]
fn unsupported_private_key_error_blames_no_algorithm() {
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0x30, 0x00]));
    let error = rustls_rustcrypto::default_provider()
        .key_provider
        .load_private_key(der)
        .err()
        .unwrap()
        .to_string();

    for algorithm in ["RSA", "ECDSA", "ED25519", "ML-DSA"] {
        assert!(!error.contains(algorithm), "{error}");
    }
}
