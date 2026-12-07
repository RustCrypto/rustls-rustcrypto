//! The TLS 1.3 cipher suites.

use alloc::boxed::Box;
use core::marker::PhantomData;

use aead::{AeadCore, AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use crypto_common::typenum::{U12, U16};
use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

use crate::{hash, hmac, quic};

/// The TLS1.3 ciphersuite TLS_CHACHA20_POLY1305_SHA256
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL);

pub(crate) static TLS13_CHACHA20_POLY1305_SHA256_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &hash::SHA256,
        // ref: <https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-limits-08.html#section-5.2.1>
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&hmac::HMAC_SHA256),
    aead_alg: &Chacha20Poly1305Aead(AeadAlgorithm(PhantomData)),
    quic: Some(&quic::KeyBuilder::<ChaCha20Poly1305> {
        header_protection: quic::HeaderProtection::ChaCha20,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-6.6>
        confidentiality_limit: u64::MAX,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-6.6>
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
    hkdf_provider: &HkdfUsingHmac(&hmac::HMAC_SHA384),
    aead_alg: &Aes256GcmAead(AeadAlgorithm(PhantomData)),
    quic: Some(&quic::KeyBuilder::<Aes256Gcm> {
        header_protection: quic::HeaderProtection::Aes256,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.1>
        confidentiality_limit: 1 << 23,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.2>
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
    hkdf_provider: &HkdfUsingHmac(&hmac::HMAC_SHA256),
    aead_alg: &Aes128GcmAead(AeadAlgorithm(PhantomData)),
    quic: Some(&quic::KeyBuilder::<Aes128Gcm> {
        header_protection: quic::HeaderProtection::Aes128,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.1>
        confidentiality_limit: 1 << 23,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.2>
        integrity_limit: 1 << 52,
        aead: PhantomData,
    }),
};

struct Chacha20Poly1305Aead(AeadAlgorithm<ChaCha20Poly1305>);

impl Tls13AeadAlgorithm for Chacha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        self.0.encrypter(key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }

    fn fips(&self) -> bool {
        false // not FIPS approved
    }
}

struct Aes256GcmAead(AeadAlgorithm<Aes256Gcm>);

impl Tls13AeadAlgorithm for Aes256GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        self.0.encrypter(key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }

    fn fips(&self) -> bool {
        super::fips()
    }
}

struct Aes128GcmAead(AeadAlgorithm<Aes128Gcm>);

impl Tls13AeadAlgorithm for Aes128GcmAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        self.0.encrypter(key, iv)
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }

    fn fips(&self) -> bool {
        super::fips()
    }
}

/// An AEAD of the RustCrypto crates with the nonce and tag lengths of TLS.
pub(crate) trait Aead:
    AeadInOut + AeadCore<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync + 'static
{
}

impl<A> Aead for A where
    A: AeadInOut + AeadCore<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync + 'static
{
}

pub(crate) const TAG_LEN: usize = 16;

// common encrypter/decrypter/key_len items for above Tls13AeadAlgorithm impls
//
// The RustCrypto crates have a type per AEAD, where aws-lc-rs has one `aead::Algorithm`.
struct AeadAlgorithm<A>(PhantomData<fn() -> A>);

impl<A: Aead> AeadAlgorithm<A> {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(AeadMessageEncrypter {
            enc_key: A::new_from_slice(key.as_ref()).ok(),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(AeadMessageDecrypter {
            dec_key: A::new_from_slice(key.as_ref()).ok(),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        A::key_size()
    }
}

struct AeadMessageEncrypter<A> {
    // The caller arranges that `key` is `key_len()` in bytes. This is `None` when it is not,
    // and every use then fails.
    enc_key: Option<A>,
    iv: Iv,
}

struct AeadMessageDecrypter<A> {
    // `None` when the key had the wrong length, as in `AeadMessageEncrypter`.
    dec_key: Option<A>,
    iv: Iv,
}

impl<A: Aead> MessageEncrypter for AeadMessageEncrypter<A> {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let enc_key = self.enc_key.as_ref().ok_or(Error::EncryptError)?;
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let tag = enc_key
            .encrypt_inout_detached(&nonce.into(), &aad, payload.as_mut().into())
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // Note: all TLS 1.3 application data records use TLSv1_2 (0x0303) as the legacy record
            // protocol version, see https://www.rfc-editor.org/rfc/rfc8446#section-5.1
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl<A: Aead> MessageDecrypter for AeadMessageDecrypter<A> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let dec_key = self.dec_key.as_ref().ok_or(Error::DecryptError)?;
        let payload = &mut msg.payload;
        let plain_len = payload
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(Error::DecryptError)?;

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(payload.len());
        let (ciphertext, tag) = payload
            .split_at_mut_checked(plain_len)
            .ok_or(Error::DecryptError)?;
        let tag = <[u8; TAG_LEN]>::try_from(&*tag).map_err(|_| Error::DecryptError)?;
        dec_key
            .decrypt_inout_detached(&nonce.into(), &aad, ciphertext.into(), &tag.into())
            .map_err(|_| Error::DecryptError)?;

        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use alloc::vec::Vec;

    use rustls::crypto::cipher::OutboundChunks;
    use rustls::crypto::tls13::OkmBlock;
    use rustls::internal::derive_traffic_key;

    use super::*;

    /// Test that contiguous plaintext and fragmented plaintext are handled identically.
    #[test]
    fn out_of_place_sealing_matches_in_place() {
        let plain = b"the quick brown fox jumps over the lazy dog";
        let chunks = [&plain[..3], &plain[3..27], &plain[27..]];

        for suite in ALL_TLS13_CIPHER_SUITES {
            let contiguous = seal(suite, OutboundChunks::Single(plain));
            let fragmented = seal(suite, OutboundChunks::new(&chunks));
            assert_eq!(contiguous, fragmented, "{:?}", suite.common.suite);
        }
    }

    /// Sealed records must open through the corresponding decrypter.
    #[test]
    fn sealed_records_open() {
        for suite in ALL_TLS13_CIPHER_SUITES {
            for plain in [&b""[..], b"hello"] {
                let mut sealed = seal(suite, OutboundChunks::Single(plain));
                let record = InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut sealed,
                );
                let mut decrypter = suite.aead_alg.decrypter(test_key(suite), Iv::from(TEST_IV));
                let opened = decrypter.decrypt(record, TEST_SEQ).unwrap();
                assert_eq!(opened.typ, ContentType::ApplicationData);
                assert_eq!(opened.payload, plain, "{:?}", suite.common.suite);
            }
        }
    }

    fn seal(suite: &Tls13CipherSuite, payload: OutboundChunks<'_>) -> Vec<u8> {
        let mut encrypter = suite.aead_alg.encrypter(test_key(suite), Iv::from(TEST_IV));
        let record = OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_3,
            payload,
        };
        let payload_len = encrypter.encrypted_payload_len(record.payload.len());
        let out = encrypter.encrypt(record, TEST_SEQ).unwrap();
        let out = out.payload.as_ref().to_vec();
        assert_eq!(out.len(), payload_len);
        out
    }

    // rustls 0.23 builds an `AeadKey` shorter than 32 bytes only through the key schedule.
    pub(crate) fn test_key(suite: &Tls13CipherSuite) -> AeadKey {
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&OkmBlock::new(&[0x22; 32]));
        derive_traffic_key(expander.as_ref(), suite.aead_alg)
    }

    static ALL_TLS13_CIPHER_SUITES: &[&Tls13CipherSuite] = &[
        TLS13_AES_128_GCM_SHA256_INTERNAL,
        TLS13_AES_256_GCM_SHA384_INTERNAL,
        TLS13_CHACHA20_POLY1305_SHA256_INTERNAL,
    ];

    const TEST_IV: [u8; 12] = [0x55; 12];
    const TEST_SEQ: u64 = 7;
}
