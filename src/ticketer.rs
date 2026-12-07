use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::sync::atomic::{AtomicUsize, Ordering};

use aes::{Aes256Dec, Aes256Enc};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyInit};
use crypto_common::OutputSizeUser;
use getrandom::rand_core::TryRng;
use hmac::{Hmac, Mac};
use rustls::Error;
use rustls::crypto::GetRandomFailed;
use rustls::server::ProducesTickets;
use sha2::Sha256;
use zeroize::Zeroizing;

const AES_256_KEY_LEN: usize = 32;
const AES_CBC_IV_LEN: usize = 16;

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
    /// Returns an error if the system random generator fails.
    #[allow(clippy::new_ret_no_self)]
    #[cfg(feature = "std")]
    pub fn new() -> Result<Arc<dyn ProducesTickets>, Error> {
        Ok(Arc::new(rustls::ticketer::TicketRotator::new(
            6 * 60 * 60,
            make_ticket_generator,
        )?))
    }
}

fn make_ticket_generator() -> Result<Box<dyn ProducesTickets>, GetRandomFailed> {
    // NOTE(XXX): Unconditionally mapping errors to `GetRandomFailed` here is slightly
    //   misleading in some cases (e.g. failure to construct a padded block cipher encrypting key).
    //   However, we can't change the return type expected from a `TicketSwitcher` `generator`
    //   without breaking semver.
    //   Tracking in https://github.com/rustls/rustls/issues/2074
    Ok(Box::new(
        Rfc5077Ticketer::new().map_err(|_| GetRandomFailed)?,
    ))
}

/// An RFC 5077 "Recommended Ticket Construction" implementation of a [`Ticketer`].
struct Rfc5077Ticketer {
    aes_encrypt_key: Aes256Enc,
    aes_decrypt_key: Aes256Dec,
    hmac_key: Hmac<Sha256>,
    key_name: [u8; 16],
    lifetime: u32,
    maximum_ciphertext_len: AtomicUsize,
}

impl Rfc5077Ticketer {
    fn new() -> Result<Self, Error> {
        let mut rand = getrandom::SysRng;

        // Generate a random AES 256 key to use for AES CBC encryption.
        let mut aes_key = Zeroizing::new([0u8; AES_256_KEY_LEN]);
        rand.try_fill_bytes(aes_key.as_mut_slice())
            .map_err(|_| GetRandomFailed)?;

        // Convert the raw AES 256 key bytes into encrypting and decrypting keys. CBC mode and
        // PKCS#7 padding are applied for each ticket, since the mode takes the IV when it is
        // made. We don't want to store just the raw key bytes as constructing the
        // cipher keys has some setup overhead.
        let aes_encrypt_key = Aes256Enc::new((&*aes_key).into());

        // Convert the raw AES 256 key bytes into a decrypting key.
        let aes_decrypt_key = Aes256Dec::new((&*aes_key).into());

        // Generate a random HMAC SHA256 key to use for HMAC authentication.
        let mut hmac_key = Zeroizing::new([0u8; 32]);
        rand.try_fill_bytes(hmac_key.as_mut_slice())
            .map_err(|_| GetRandomFailed)?;
        let hmac_key = Hmac::<Sha256>::new_from_slice(hmac_key.as_slice())
            .map_err(|_| Error::General("invalid HMAC key".into()))?;

        // Generate a random key name.
        let mut key_name = [0u8; 16];
        rand.try_fill_bytes(&mut key_name)
            .map_err(|_| GetRandomFailed)?;

        Ok(Self {
            aes_encrypt_key,
            aes_decrypt_key,
            hmac_key,
            key_name,
            lifetime: 60 * 60 * 12,
            maximum_ciphertext_len: AtomicUsize::new(0),
        })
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
        // Encrypt the ticket state, under a random IV of appropriate size.
        let mut iv = [0u8; AES_CBC_IV_LEN];
        getrandom::SysRng.try_fill_bytes(&mut iv).ok()?;
        let encrypted_state =
            cbc::Encryptor::inner_iv_init(self.aes_encrypt_key.clone(), (&iv).into())
                .encrypt_padded_vec::<Pkcs7>(message);
        let iv: &[u8] = &iv;

        // Produce the MAC tag over the relevant context & encrypted state.
        // Quoting RFC 5077:
        //   "The Message Authentication Code (MAC) is calculated using HMAC-SHA-256 over
        //    key_name (16 octets) and IV (16 octets), followed by the length of
        //    the encrypted_state field (2 octets) and its contents (variable
        //    length)."
        let mut hmac_data =
            Vec::with_capacity(self.key_name.len() + iv.len() + 2 + encrypted_state.len());
        hmac_data.extend(&self.key_name);
        hmac_data.extend(iv);
        hmac_data.extend(u16::try_from(encrypted_state.len()).ok()?.to_be_bytes());
        hmac_data.extend(&encrypted_state);
        let tag = self
            .hmac_key
            .clone()
            .chain_update(&hmac_data)
            .finalize()
            .into_bytes();
        let tag = tag.as_slice();

        // Combine the context, the encrypted state, and the tag to produce the final ciphertext.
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
        let tag_len = Hmac::<Sha256>::output_size();
        let (enc_state, mac) =
            ciphertext.split_at_checked(ciphertext.len().checked_sub(tag_len)?)?;

        // Reconstitute the HMAC data to verify the tag.
        let mut hmac_data =
            Vec::with_capacity(alleged_key_name.len() + iv.len() + 2 + enc_state.len());
        hmac_data.extend(alleged_key_name);
        hmac_data.extend(iv);
        hmac_data.extend(u16::try_from(enc_state.len()).ok()?.to_be_bytes());
        hmac_data.extend(enc_state);
        self.hmac_key
            .clone()
            .chain_update(&hmac_data)
            .verify_slice(mac)
            .ok()?;

        // Convert the raw IV back into an appropriate decryption context.
        let iv: &[u8; AES_CBC_IV_LEN] = iv.try_into().ok()?;

        // And finally, decrypt the encrypted state.
        cbc::Decryptor::inner_iv_init(self.aes_decrypt_key.clone(), iv.into())
            .decrypt_padded_vec::<Pkcs7>(enc_state)
            .ok()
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn basic_pairwise_test() {
        let t = Ticketer::new().unwrap();
        assert!(t.enabled());
        let cipher = t.encrypt(b"hello world").unwrap();
        let plain = t.decrypt(&cipher).unwrap();
        assert_eq!(plain, b"hello world");
    }

    #[test]
    fn refuses_decrypt_before_encrypt() {
        let t = Ticketer::new().unwrap();
        assert_eq!(t.decrypt(b"hello"), None);
    }

    #[test]
    fn refuses_decrypt_larger_than_largest_encryption() {
        let t = Ticketer::new().unwrap();
        let mut cipher = t.encrypt(b"hello world").unwrap();
        assert_eq!(t.decrypt(&cipher), Some(b"hello world".to_vec()));

        // obviously this would never work anyway, but this
        // and `cannot_decrypt_before_encrypt` exercise the
        // first branch in `decrypt()`
        cipher.push(0);
        assert_eq!(t.decrypt(&cipher), None);
    }

    #[test]
    fn refuses_decrypt_truncated_ciphertext() {
        let t = make_ticket_generator().unwrap();
        let cipher = t.encrypt(b"hello world").unwrap();
        assert_eq!(t.decrypt(&cipher), Some(b"hello world".to_vec()));

        // a truncation is rejected at any length; lengths that leave fewer
        // bytes than the trailing tag after the key_name and iv prefix
        // exercise the final split.
        for len in 0..cipher.len() {
            assert_eq!(t.decrypt(&cipher[..len]), None);
        }
    }

    #[test]
    fn rfc5077ticketer_is_debug_and_producestickets() {
        use alloc::format;

        use super::*;

        let t = make_ticket_generator().unwrap();

        assert_eq!(format!("{t:?}"), "Rfc5077Ticketer { lifetime: 43200 }");
        assert!(t.enabled());
        assert_eq!(t.lifetime(), 43200);
    }
}
