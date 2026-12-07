//! The TLS 1.2 cipher suites.

use alloc::boxed::Box;
use core::marker::PhantomData;

use aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, NONCE_LEN, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::{CipherSuiteCommon, KeyExchangeAlgorithm};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, Error, SignatureScheme, SupportedCipherSuite,
    Tls12CipherSuite,
};

use crate::tls13::{Aead, TAG_LEN};
use crate::{hash, hmac};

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
        prf_provider: &PrfUsingHmac(&hmac::HMAC_SHA256),
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &ChaCha20Poly1305,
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
        kx: KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_RSA_SCHEMES,
        prf_provider: &PrfUsingHmac(&hmac::HMAC_SHA256),
        aead_alg: &ChaCha20Poly1305,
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
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &AES128_GCM,
    prf_provider: &PrfUsingHmac(&hmac::HMAC_SHA256),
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
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    prf_provider: &PrfUsingHmac(&hmac::HMAC_SHA384),
    aead_alg: &AES256_GCM,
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
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &AES128_GCM,
    prf_provider: &PrfUsingHmac(&hmac::HMAC_SHA256),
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
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    prf_provider: &PrfUsingHmac(&hmac::HMAC_SHA384),
    aead_alg: &AES256_GCM,
};

static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

pub(crate) static AES128_GCM: GcmAlgorithm<Aes128Gcm> = GcmAlgorithm(PhantomData);
pub(crate) static AES256_GCM: GcmAlgorithm<Aes256Gcm> = GcmAlgorithm(PhantomData);

// The RustCrypto crates have a type per AEAD, where aws-lc-rs has one `aead::Algorithm`.
pub(crate) struct GcmAlgorithm<A>(PhantomData<fn() -> A>);

impl<A: Aead> Tls12AeadAlgorithm for GcmAlgorithm<A> {
    fn decrypter(&self, dec_key: AeadKey, dec_iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(GcmMessageDecrypter {
            dec_key: A::new_from_slice(dec_key.as_ref()).ok(),
            dec_salt: dec_iv.try_into().ok(),
        })
    }

    fn encrypter(
        &self,
        enc_key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        // We reuse the nonce construction from RFC7905 and TLS13: a random starting point,
        // XOR'd with the sequence number.
        //
        // The most important property is that nonce is unique per key, which is satisfied by
        // this construction, even if the nonce is not monotonically increasing.
        Box::new(GcmMessageEncrypter {
            enc_key: A::new_from_slice(enc_key.as_ref()).ok(),
            iv: gcm_iv(write_iv, explicit),
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: A::key_size(),
            fixed_iv_len: GCM_SALT_LEN,
            explicit_nonce_len: GCM_EXPLICIT_NONCE_LEN,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        write_iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let iv = gcm_iv(write_iv, explicit).ok_or(UnsupportedOperationError)?;
        match A::key_size() {
            16 => Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv }),
            32 => Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv }),
            _ => Err(UnsupportedOperationError),
        }
    }

    fn fips(&self) -> bool {
        super::fips()
    }
}

pub(crate) struct ChaCha20Poly1305;

impl Tls12AeadAlgorithm for ChaCha20Poly1305 {
    fn decrypter(&self, dec_key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(ChaCha20Poly1305MessageDecrypter {
            dec_key: chacha20poly1305::ChaCha20Poly1305::new_from_slice(dec_key.as_ref()).ok(),
            dec_offset: chacha20_iv(iv),
        })
    }

    fn encrypter(&self, enc_key: AeadKey, enc_iv: &[u8], _: &[u8]) -> Box<dyn MessageEncrypter> {
        Box::new(ChaCha20Poly1305MessageEncrypter {
            enc_key: chacha20poly1305::ChaCha20Poly1305::new_from_slice(enc_key.as_ref()).ok(),
            enc_offset: chacha20_iv(enc_iv),
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 32,
            fixed_iv_len: 12,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        // This should always be true because KeyBlockShape and the Iv nonce len are in agreement.
        let iv = chacha20_iv(iv).ok_or(UnsupportedOperationError)?;
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }

    fn fips(&self) -> bool {
        false // not FIPS approved
    }
}

/// A `MessageEncrypter` for AES-GCM AEAD ciphersuites. TLS 1.2 only.
struct GcmMessageEncrypter<A> {
    // The key and the IV are `None` when their length was wrong, and every use then fails.
    enc_key: Option<A>,
    iv: Option<Iv>,
}

/// A `MessageDecrypter` for AES-GCM AEAD ciphersuites.  TLS1.2 only.
struct GcmMessageDecrypter<A> {
    // The key and the salt are `None` when their length was wrong, and every use then fails.
    dec_key: Option<A>,
    dec_salt: Option<[u8; GCM_SALT_LEN]>,
}

const GCM_SALT_LEN: usize = 4;
const GCM_EXPLICIT_NONCE_LEN: usize = 8;
const GCM_OVERHEAD: usize = GCM_EXPLICIT_NONCE_LEN + 16;

// `rustls::msgs::fragmenter::MAX_FRAGMENT_LEN`, which rustls 0.23 does not export.
const MAX_FRAGMENT_LEN: usize = 16384;

impl<A: Aead> MessageDecrypter for GcmMessageDecrypter<A> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let (Some(dec_key), Some(dec_salt)) = (&self.dec_key, &self.dec_salt) else {
            return Err(Error::DecryptError);
        };
        let plain_len = msg
            .payload
            .len()
            .checked_sub(GCM_OVERHEAD)
            .ok_or(Error::DecryptError)?;

        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);

        let payload = &mut msg.payload;
        let (explicit, rest) = payload
            .split_at_mut_checked(GCM_EXPLICIT_NONCE_LEN)
            .ok_or(Error::DecryptError)?;
        let (ciphertext, tag) = rest
            .split_at_mut_checked(plain_len)
            .ok_or(Error::DecryptError)?;

        let nonce = {
            let mut nonce = [0u8; NONCE_LEN];
            for (dst, src) in nonce.iter_mut().zip(dec_salt.iter().chain(&*explicit)) {
                *dst = *src;
            }
            nonce
        };
        let tag = <[u8; TAG_LEN]>::try_from(&*tag).map_err(|_| Error::DecryptError)?;

        dec_key
            .decrypt_inout_detached(&nonce.into(), &aad, ciphertext.into(), &tag.into())
            .map_err(|_| Error::DecryptError)?;

        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        Ok(
            msg.into_plain_message_range(
                GCM_EXPLICIT_NONCE_LEN..GCM_EXPLICIT_NONCE_LEN + plain_len,
            ),
        )
    }
}

impl<A: Aead> MessageEncrypter for GcmMessageEncrypter<A> {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let (Some(enc_key), Some(iv)) = (&self.enc_key, &self.iv) else {
            return Err(Error::EncryptError);
        };
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        let nonce = Nonce::new(iv, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        let [_, _, _, _, explicit @ ..] = nonce;
        payload.extend_from_slice(&explicit);
        payload.extend_from_chunks(&msg.payload);

        let plain = payload
            .as_mut()
            .get_mut(GCM_EXPLICIT_NONCE_LEN..)
            .ok_or(Error::EncryptError)?;
        enc_key
            .encrypt_inout_detached(&nonce.into(), &aad, plain.into())
            .map(|tag| payload.extend_from_slice(&tag))
            .map_err(|_| Error::EncryptError)?;

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + GCM_EXPLICIT_NONCE_LEN + TAG_LEN
    }
}

/// The RFC7905/RFC7539 ChaCha20Poly1305 construction.
/// This implementation does the AAD construction required in TLS1.2.
/// TLS1.3 uses `AeadMessageEncrypter`.
struct ChaCha20Poly1305MessageEncrypter {
    // The key and the offset are `None` when their length was wrong, and every use then fails.
    enc_key: Option<chacha20poly1305::ChaCha20Poly1305>,
    enc_offset: Option<Iv>,
}

/// The RFC7905/RFC7539 ChaCha20Poly1305 construction.
/// This implementation does the AAD construction required in TLS1.2.
/// TLS1.3 uses `AeadMessageDecrypter`.
struct ChaCha20Poly1305MessageDecrypter {
    // The key and the offset are `None` when their length was wrong, and every use then fails.
    dec_key: Option<chacha20poly1305::ChaCha20Poly1305>,
    dec_offset: Option<Iv>,
}

const CHACHAPOLY1305_OVERHEAD: usize = 16;

impl MessageDecrypter for ChaCha20Poly1305MessageDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let (Some(dec_key), Some(dec_offset)) = (&self.dec_key, &self.dec_offset) else {
            return Err(Error::DecryptError);
        };
        let plain_len = msg
            .payload
            .len()
            .checked_sub(CHACHAPOLY1305_OVERHEAD)
            .ok_or(Error::DecryptError)?;

        let nonce = Nonce::new(dec_offset, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plain_len);

        let payload = &mut msg.payload;
        let (ciphertext, tag) = payload
            .split_at_mut_checked(plain_len)
            .ok_or(Error::DecryptError)?;
        let tag = <[u8; TAG_LEN]>::try_from(&*tag).map_err(|_| Error::DecryptError)?;
        dec_key
            .decrypt_inout_detached(&nonce.into(), &aad, ciphertext.into(), &tag.into())
            .map_err(|_| Error::DecryptError)?;

        if plain_len > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}

impl MessageEncrypter for ChaCha20Poly1305MessageEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let (Some(enc_key), Some(enc_offset)) = (&self.enc_key, &self.enc_offset) else {
            return Err(Error::EncryptError);
        };
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        let nonce = Nonce::new(enc_offset, seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        payload.extend_from_chunks(&msg.payload);

        let tag = enc_key
            .encrypt_inout_detached(&nonce.into(), &aad, payload.as_mut().into())
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + CHACHAPOLY1305_OVERHEAD
    }
}

fn chacha20_iv(iv: &[u8]) -> Option<Iv> {
    <[u8; NONCE_LEN]>::try_from(iv).ok().map(Iv::new)
}

// `None` when `write_iv` is not 4 bytes or `explicit` is not 8 bytes long.
fn gcm_iv(write_iv: &[u8], explicit: &[u8]) -> Option<Iv> {
    if write_iv.len() != GCM_SALT_LEN || explicit.len() != GCM_EXPLICIT_NONCE_LEN {
        return None;
    }

    // The GCM nonce is constructed from a 32-bit 'salt' derived
    // from the master-secret, and a 64-bit explicit part,
    // with no specified construction.  Thanks for that.
    //
    // We use the same construction as TLS1.3/ChaCha20Poly1305:
    // a starting point extracted from the key block, xored with
    // the sequence number.
    let mut iv = [0; NONCE_LEN];
    for (dst, src) in iv.iter_mut().zip(write_iv.iter().chain(explicit)) {
        *dst = *src;
    }

    Some(Iv::new(iv))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use alloc::vec::Vec;

    use rustls::crypto::cipher::OutboundChunks;
    use rustls::crypto::tls13::OkmBlock;
    use rustls::internal::derive_traffic_key;
    use rustls::{ContentType, ProtocolVersion};

    use super::*;
    use crate::tls13::{TLS13_AES_128_GCM_SHA256_INTERNAL, TLS13_AES_256_GCM_SHA384_INTERNAL};

    /// Test that contiguous plaintext and fragmented plaintext are handled identically.
    #[test]
    fn out_of_place_sealing_matches_in_place() {
        let plain = b"the quick brown fox jumps over the lazy dog";
        let chunks = [&plain[..3], &plain[3..27], &plain[27..]];

        for suite in ALL_TLS12_CIPHER_SUITES {
            let contiguous = seal(suite, OutboundChunks::Single(plain));
            let fragmented = seal(suite, OutboundChunks::new(&chunks));
            assert_eq!(contiguous, fragmented, "{:?}", suite.common.suite);
        }
    }

    /// Sealed records must open through the corresponding decrypter.
    #[test]
    fn sealed_records_open() {
        for suite in ALL_TLS12_CIPHER_SUITES {
            for plain in [&b""[..], b"hello"] {
                let mut sealed = seal(suite, OutboundChunks::Single(plain));
                let record = InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut sealed,
                );
                let shape = suite.aead_alg.key_block_shape();
                let mut decrypter = suite
                    .aead_alg
                    .decrypter(test_key(shape.enc_key_len), &TEST_IV[..shape.fixed_iv_len]);
                let opened = decrypter.decrypt(record, TEST_SEQ).unwrap();
                assert_eq!(opened.payload, plain, "{:?}", suite.common.suite);
            }
        }
    }

    #[test]
    fn oversized_records_are_refused() {
        for suite in ALL_TLS12_CIPHER_SUITES {
            let plain = [0x5a; MAX_FRAGMENT_LEN + 1];
            let mut sealed = seal(suite, OutboundChunks::Single(&plain));
            let record = InboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                &mut sealed,
            );
            let shape = suite.aead_alg.key_block_shape();
            let mut decrypter = suite
                .aead_alg
                .decrypter(test_key(shape.enc_key_len), &TEST_IV[..shape.fixed_iv_len]);
            assert_eq!(
                decrypter.decrypt(record, TEST_SEQ).err(),
                Some(Error::PeerSentOversizedRecord),
                "{:?}",
                suite.common.suite
            );
        }
    }

    fn seal(suite: &Tls12CipherSuite, payload: OutboundChunks<'_>) -> Vec<u8> {
        let shape = suite.aead_alg.key_block_shape();
        let mut encrypter = suite.aead_alg.encrypter(
            test_key(shape.enc_key_len),
            &TEST_IV[..shape.fixed_iv_len],
            &TEST_EXPLICIT[..shape.explicit_nonce_len],
        );
        let record = OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload,
        };
        let payload_len = encrypter.encrypted_payload_len(record.payload.len());
        let out = encrypter.encrypt(record, TEST_SEQ).unwrap();
        let out = out.payload.as_ref().to_vec();
        assert_eq!(out.len(), payload_len);
        out
    }

    // rustls 0.23 builds an `AeadKey` shorter than 32 bytes only through the key schedule.
    fn test_key(len: usize) -> AeadKey {
        let suite = match len {
            16 => TLS13_AES_128_GCM_SHA256_INTERNAL,
            _ => TLS13_AES_256_GCM_SHA384_INTERNAL,
        };
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&OkmBlock::new(&[0x22; 32]));
        derive_traffic_key(expander.as_ref(), suite.aead_alg)
    }

    static ALL_TLS12_CIPHER_SUITES: &[&Tls12CipherSuite] = &[
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256_INTERNAL,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384_INTERNAL,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_INTERNAL,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_INTERNAL,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_INTERNAL,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_INTERNAL,
    ];

    const TEST_IV: [u8; NONCE_LEN] = [0x55; NONCE_LEN];
    const TEST_EXPLICIT: [u8; GCM_EXPLICIT_NONCE_LEN] = [0x66; GCM_EXPLICIT_NONCE_LEN];
    const TEST_SEQ: u64 = 7;
}
