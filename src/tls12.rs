//! The TLS 1.2 cipher suites.

use rustls::crypto::CipherSuiteCommon;
use rustls::{CipherSuite, SignatureScheme, SupportedCipherSuite, Tls12CipherSuite};

use crate::{aead, hash, hmac};

/// The TLS1.2 ciphersuite TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256.
pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_INTERNAL);

static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_INTERNAL: &Tls12CipherSuite =
    &Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::SHA256,
            confidentiality_limit: u64::MAX,
        },
        prf_provider: &rustls::crypto::tls12::PrfUsingHmac(&hmac::HMAC_SHA256),
        kx: rustls::crypto::KeyExchangeAlgorithm::ECDHE,
        sign: &TLS12_ECDSA_SCHEMES,
        aead_alg: &aead::chacha20::Chacha20Poly1305,
    };

/// The TLS1.2 ciphersuite TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_INTERNAL);

static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_INTERNAL: &Tls12CipherSuite =
    &Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: rustls::crypto::KeyExchangeAlgorithm::ECDHE,
        sign: &TLS12_RSA_SCHEMES,
        prf_provider: &rustls::crypto::tls12::PrfUsingHmac(&hmac::HMAC_SHA256),
        aead_alg: &aead::chacha20::Chacha20Poly1305,
    };

/// The TLS1.2 ciphersuite TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_INTERNAL);

static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_INTERNAL: &Tls12CipherSuite = &Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: 1 << 24,
    },
    kx: rustls::crypto::KeyExchangeAlgorithm::ECDHE,
    sign: &TLS12_RSA_SCHEMES,
    aead_alg: &aead::gcm::Tls12Aes128Gcm,
    prf_provider: &rustls::crypto::tls12::PrfUsingHmac(&hmac::HMAC_SHA256),
};

/// The TLS1.2 ciphersuite TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
pub static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_INTERNAL);

static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_INTERNAL: &Tls12CipherSuite = &Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        confidentiality_limit: 1 << 24,
    },
    kx: rustls::crypto::KeyExchangeAlgorithm::ECDHE,
    sign: &TLS12_RSA_SCHEMES,
    prf_provider: &rustls::crypto::tls12::PrfUsingHmac(&hmac::HMAC_SHA384),
    aead_alg: &aead::gcm::Tls12Aes256Gcm,
};

/// The TLS1.2 ciphersuite TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_INTERNAL);

static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_INTERNAL: &Tls12CipherSuite = &Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: 1 << 24,
    },
    kx: rustls::crypto::KeyExchangeAlgorithm::ECDHE,
    sign: &TLS12_ECDSA_SCHEMES,
    aead_alg: &aead::gcm::Tls12Aes128Gcm,
    prf_provider: &rustls::crypto::tls12::PrfUsingHmac(&hmac::HMAC_SHA256),
};

/// The TLS1.2 ciphersuite TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
pub static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_INTERNAL);

static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_INTERNAL: &Tls12CipherSuite = &Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        confidentiality_limit: 1 << 24,
    },
    kx: rustls::crypto::KeyExchangeAlgorithm::ECDHE,
    sign: &TLS12_ECDSA_SCHEMES,
    prf_provider: &rustls::crypto::tls12::PrfUsingHmac(&hmac::HMAC_SHA384),
    aead_alg: &aead::gcm::Tls12Aes256Gcm,
};

const TLS12_ECDSA_SCHEMES: [SignatureScheme; 4] = [
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

const TLS12_RSA_SCHEMES: [SignatureScheme; 6] = [
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];
