use alloc::boxed::Box;
use core::marker::PhantomData;

use aead::{AeadCore, AeadInOut, KeyInit};
use aes_gcm::aes::cipher::BlockCipherEncrypt;
use aes_gcm::aes::{Aes128, Aes256};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use crypto_common::typenum::{U12, U16};
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::{Error, quic};

const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;
const CHACHA20_BLOCK_LEN: u64 = 64;

#[derive(Debug, Clone, Copy)]
pub enum HeaderProtection {
    Aes128,
    Aes256,
    ChaCha20,
}

enum HeaderCipher {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
    ChaCha20([u8; 32]),
}

impl HeaderCipher {
    fn new(algorithm: HeaderProtection, key: &[u8]) -> Option<Self> {
        let cipher = match algorithm {
            HeaderProtection::Aes128 => Self::Aes128(Box::new(Aes128::new_from_slice(key).ok()?)),
            HeaderProtection::Aes256 => Self::Aes256(Box::new(Aes256::new_from_slice(key).ok()?)),
            HeaderProtection::ChaCha20 => Self::ChaCha20(key.try_into().ok()?),
        };
        Some(cipher)
    }

    fn mask(&self, sample: &[u8]) -> Option<[u8; 5]> {
        let sample: [u8; SAMPLE_LEN] = sample.try_into().ok()?;
        let mask = match self {
            Self::Aes128(cipher) => {
                let mut block = sample.into();
                cipher.encrypt_block(&mut block);
                let [m0, m1, m2, m3, m4, ..] = block.0;
                [m0, m1, m2, m3, m4]
            }
            Self::Aes256(cipher) => {
                let mut block = sample.into();
                cipher.encrypt_block(&mut block);
                let [m0, m1, m2, m3, m4, ..] = block.0;
                [m0, m1, m2, m3, m4]
            }
            Self::ChaCha20(key) => {
                let (counter, nonce) = sample.split_first_chunk::<4>()?;
                let mut cipher = ChaCha20::new_from_slices(key, nonce).ok()?;
                cipher
                    .try_seek(u64::from(u32::from_le_bytes(*counter)) * CHACHA20_BLOCK_LEN)
                    .ok()?;
                let mut mask = [0u8; 5];
                cipher.try_apply_keystream(&mut mask).ok()?;
                mask
            }
        };
        Some(mask)
    }
}

// The cipher is `None` when the key has the wrong length, and every use then fails.
pub struct HeaderProtectionKey(Option<HeaderCipher>);

impl HeaderProtectionKey {
    pub fn new(algorithm: HeaderProtection, key: AeadKey) -> Self {
        Self(HeaderCipher::new(algorithm, key.as_ref()))
    }

    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), Error> {
        // This implements "Header Protection Application" almost verbatim.
        // <https://www.rfc-editor.org/info/rfc9001#section-5.4.1>

        let [first_mask, pn_mask @ ..] = self
            .0
            .as_ref()
            .and_then(|cipher| cipher.mask(sample))
            .ok_or_else(|| Error::General("sample of invalid length".into()))?;

        // It is OK for the `mask` to be longer than `packet_number`,
        // but a valid `packet_number` will never be longer than `mask`.
        if packet_number.len() > pn_mask.len() {
            return Err(Error::General("packet number too long".into()));
        }

        // Infallible from this point on. Before this point, `first` and
        // `packet_number` are unchanged.

        const LONG_HEADER_FORM: u8 = 0x80;
        let bits = match *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
            true => 0x0f,  // Long header: 4 bits masked
            false => 0x1f, // Short header: 5 bits masked
        };

        let first_plain = match masked {
            // When unmasking, use the packet length bits after unmasking
            true => *first ^ (first_mask & bits),
            // When masking, use the packet length bits before masking
            false => *first,
        };
        let pn_len = usize::from(first_plain & 0x03) + 1;

        *first ^= first_mask & bits;
        for (dst, m) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *dst ^= m;
        }

        Ok(())
    }
}

impl quic::HeaderProtectionKey for HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    #[inline]
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

pub struct PacketKey<A> {
    /// Encrypts or decrypts a packet's payload
    // The cipher is `None` when the key has the wrong length, and every use then fails.
    cipher: Option<A>,
    /// Computes unique nonces for each packet
    iv: Iv,
    /// Confidentiality limit (see [`quic::PacketKey::confidentiality_limit`])
    confidentiality_limit: u64,
    /// Integrity limit (see [`quic::PacketKey::integrity_limit`])
    integrity_limit: u64,
}

impl<A> PacketKey<A>
where
    A: AeadInOut + AeadCore<NonceSize = U12, TagSize = U16> + KeyInit,
{
    pub fn new(key: AeadKey, iv: Iv, confidentiality_limit: u64, integrity_limit: u64) -> Self {
        Self {
            cipher: A::new_from_slice(key.as_ref()).ok(),
            iv,
            confidentiality_limit,
            integrity_limit,
        }
    }

    fn encrypt(&self, nonce: Nonce, header: &[u8], payload: &mut [u8]) -> Result<quic::Tag, Error> {
        let cipher = self.cipher.as_ref().ok_or(Error::EncryptError)?;
        let tag = cipher
            .encrypt_inout_detached(&nonce.0.into(), header, payload.into())
            .map_err(|_| Error::EncryptError)?;
        Ok(quic::Tag::from(tag.as_ref()))
    }

    fn decrypt<'a>(
        &self,
        nonce: Nonce,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let cipher = self.cipher.as_ref().ok_or(Error::DecryptError)?;
        let plain_len = payload
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(Error::DecryptError)?;
        let (plain, tag) = payload.split_at_mut(plain_len);
        let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Error::DecryptError)?;
        cipher
            .decrypt_inout_detached(&nonce.0.into(), header, plain.into(), &tag.into())
            .map_err(|_| Error::DecryptError)?;
        Ok(plain)
    }
}

impl<A> quic::PacketKey for PacketKey<A>
where
    A: AeadInOut + AeadCore<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync,
{
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.encrypt(Nonce::new(&self.iv, packet_number), header, payload)
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let nonce = Nonce::for_path(path_id, &self.iv, packet_number);
        self.encrypt(nonce, header, payload)
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.decrypt(Nonce::new(&self.iv, packet_number), header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let nonce = Nonce::for_path(path_id, &self.iv, packet_number);
        self.decrypt(nonce, header, payload)
    }

    /// Tag length for the underlying AEAD algorithm
    #[inline]
    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    /// Confidentiality limit (see [`quic::PacketKey::confidentiality_limit`])
    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    /// Integrity limit (see [`quic::PacketKey::integrity_limit`])
    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

pub struct KeyBuilder<A> {
    pub header_protection: HeaderProtection,
    pub confidentiality_limit: u64,
    pub integrity_limit: u64,
    pub aead: PhantomData<fn() -> A>,
}

impl<A> quic::Algorithm for KeyBuilder<A>
where
    A: AeadInOut + AeadCore<NonceSize = U12, TagSize = U16> + KeyInit + Send + Sync + 'static,
{
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(PacketKey::<A>::new(
            key,
            iv,
            self.confidentiality_limit,
            self.integrity_limit,
        ))
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(HeaderProtectionKey::new(self.header_protection, key))
    }

    fn aead_key_len(&self) -> usize {
        A::key_size()
    }

    fn fips(&self) -> bool {
        super::fips()
    }
}
