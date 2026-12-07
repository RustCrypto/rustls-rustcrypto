#[cfg(feature = "alloc")]
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::sync::atomic::{AtomicUsize, Ordering};

use aes::Aes256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyInit};
use getrandom::rand_core::TryRng;
use hmac::{Hmac, Mac};
use rustls::Error;
use rustls::crypto::GetRandomFailed;
use rustls::server::ProducesTickets;
use sha2::Sha256;
use zeroize::Zeroizing;

const AES_256_KEY_LEN: usize = 32;
const AES_CBC_IV_LEN: usize = 16;
const TAG_LEN: usize = 32;

/// A concrete, safe ticket creation mechanism.
#[allow(missing_debug_implementations, missing_copy_implementations)]
pub struct Ticketer {}

impl Ticketer {
    /// Make the recommended `Ticketer`.  This produces tickets
    /// with a 12 hour life and randomly generated keys.
    ///
    /// The `Ticketer` uses the [RFC 5077 §4] "Recommended Ticket Construction",
    /// using AES 256 for encryption and HMAC-SHA256 for ciphertext authentication.
    ///
    /// [RFC 5077 §4]: https://www.rfc-editor.org/rfc/rfc5077#section-4
    ///
    /// # Errors
    ///
    /// Returns an error if the system generator fails.
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Result<Arc<dyn ProducesTickets>, Error> {
        Ok(Arc::new(rustls::ticketer::TicketRotator::new(
            6 * 60 * 60,
            make_ticket_generator,
        )?))
    }
}

fn make_ticket_generator() -> Result<Box<dyn ProducesTickets>, GetRandomFailed> {
    Ok(Box::new(Rfc5077Ticketer::new()?))
}

fn fill_random(bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
    getrandom::SysRng
        .try_fill_bytes(bytes)
        .map_err(|_| GetRandomFailed)
}

/// An RFC 5077 "Recommended Ticket Construction" implementation of a [`Ticketer`].
struct Rfc5077Ticketer {
    aes_key: Aes256,
    hmac_key: Hmac<Sha256>,
    key_name: [u8; 16],
    lifetime: u32,
    maximum_ciphertext_len: AtomicUsize,
}

impl Rfc5077Ticketer {
    fn new() -> Result<Self, GetRandomFailed> {
        // Generate a random AES 256 key to use for AES CBC encryption.
        let mut aes_key = Zeroizing::new([0u8; AES_256_KEY_LEN]);
        fill_random(aes_key.as_mut_slice())?;

        // Generate a random HMAC SHA256 key to use for HMAC authentication.
        let mut hmac_key = Zeroizing::new([0u8; TAG_LEN]);
        fill_random(hmac_key.as_mut_slice())?;

        // Generate a random key name.
        let mut key_name = [0u8; 16];
        fill_random(&mut key_name)?;

        Ok(Self {
            aes_key: Aes256::new((&*aes_key).into()),
            // HMAC accepts a key of any length.
            hmac_key: Hmac::new_from_slice(hmac_key.as_slice()).map_err(|_| GetRandomFailed)?,
            key_name,
            lifetime: 60 * 60 * 12,
            maximum_ciphertext_len: AtomicUsize::new(0),
        })
    }

    /// Returns the MAC over what RFC 5077 names: the key name, the IV, the length of the
    /// encrypted state and the encrypted state.
    fn mac(&self, key_name: &[u8], iv: &[u8], encrypted_state: &[u8]) -> Option<Hmac<Sha256>> {
        let mut mac = self.hmac_key.clone();
        mac.update(key_name);
        mac.update(iv);
        mac.update(&u16::try_from(encrypted_state.len()).ok()?.to_be_bytes());
        mac.update(encrypted_state);
        Some(mac)
    }
}

impl ProducesTickets for Rfc5077Ticketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.lifetime
    }

    /// Encrypt `message` and return the ciphertext.
    fn encrypt(&self, message: &[u8]) -> Option<Vec<u8>> {
        let mut iv = [0u8; AES_CBC_IV_LEN];
        fill_random(&mut iv).ok()?;
        let encryptor = cbc::Encryptor::inner_iv_init(self.aes_key.clone(), (&iv).into());
        let encrypted_state = encryptor.encrypt_padded_vec::<Pkcs7>(message);

        let tag = self
            .mac(&self.key_name, &iv, &encrypted_state)?
            .finalize()
            .into_bytes();

        // Ciphertext structure is:
        //   key_name: [u8; 16]
        //   iv: [u8; 16]
        //   encrypted_state: [u8, _]
        //   mac tag: [u8; 32]
        let mut ciphertext =
            Vec::with_capacity(self.key_name.len() + iv.len() + encrypted_state.len() + tag.len());
        ciphertext.extend(self.key_name);
        ciphertext.extend(iv);
        ciphertext.extend(encrypted_state);
        ciphertext.extend(tag);

        self.maximum_ciphertext_len
            .fetch_max(ciphertext.len(), Ordering::SeqCst);

        Some(ciphertext)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        if ciphertext.len() > self.maximum_ciphertext_len.load(Ordering::SeqCst) {
            return None;
        }

        // Split off the key name from the remaining ciphertext.
        let (alleged_key_name, ciphertext) = ciphertext.split_at_checked(self.key_name.len())?;

        // Split off the IV from the remaining ciphertext.
        let (iv, ciphertext) = ciphertext.split_at_checked(AES_CBC_IV_LEN)?;

        // And finally, split the encrypted state from the tag.
        let (enc_state, mac) =
            ciphertext.split_at_checked(ciphertext.len().checked_sub(TAG_LEN)?)?;

        // The tag is compared in constant time.
        self.mac(alleged_key_name, iv, enc_state)?
            .verify_slice(mac)
            .ok()?;

        let iv: &[u8; AES_CBC_IV_LEN] = iv.try_into().ok()?;
        let decryptor = cbc::Decryptor::inner_iv_init(self.aes_key.clone(), iv.into());
        decryptor.decrypt_padded_vec::<Pkcs7>(enc_state).ok()
    }
}

impl Debug for Rfc5077Ticketer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // Note: we deliberately omit keys from the debug output.
        f.debug_struct("Rfc5077Ticketer")
            .field("lifetime", &self.lifetime)
            .finish()
    }
}
