//! The TLS 1.3 cipher suites.

use core::marker::PhantomData;

use rustls::crypto::CipherSuiteCommon;
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};

use crate::{aead, hash, hmac, quic};

/// The TLS1.3 ciphersuite TLS_CHACHA20_POLY1305_SHA256
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL);

pub(crate) static TLS13_CHACHA20_POLY1305_SHA256_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::HMAC_SHA256),
    aead_alg: &aead::chacha20::Chacha20Poly1305,
    quic: Some(&quic::KeyBuilder::<chacha20poly1305::ChaCha20Poly1305> {
        header_protection: quic::HeaderProtection::ChaCha20,
        confidentiality_limit: u64::MAX,
        integrity_limit: 1 << 36,
        aead: PhantomData,
    }),
};

/// The TLS1.3 ciphersuite TLS_AES_256_GCM_SHA384
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_AES_256_GCM_SHA384_INTERNAL);

pub(crate) static TLS13_AES_256_GCM_SHA384_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::HMAC_SHA384),
    aead_alg: &aead::gcm::Tls13Aes256Gcm,
    quic: Some(&quic::KeyBuilder::<aes_gcm::Aes256Gcm> {
        header_protection: quic::HeaderProtection::Aes256,
        confidentiality_limit: 1 << 23,
        integrity_limit: 1 << 52,
        aead: PhantomData,
    }),
};

/// The TLS1.3 ciphersuite TLS_AES_128_GCM_SHA256
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_AES_128_GCM_SHA256_INTERNAL);

pub(crate) static TLS13_AES_128_GCM_SHA256_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(&hmac::HMAC_SHA256),
    aead_alg: &aead::gcm::Tls13Aes128Gcm,
    quic: Some(&quic::KeyBuilder::<aes_gcm::Aes128Gcm> {
        header_protection: quic::HeaderProtection::Aes128,
        confidentiality_limit: 1 << 23,
        integrity_limit: 1 << 52,
        aead: PhantomData,
    }),
};
