#[cfg(feature = "alloc")]
use alloc::{boxed::Box, format, sync::Arc};
use core::marker::PhantomData;

use pkcs8::DecodePrivateKey;
use pki_types::{PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer, alg_id};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{SignatureAlgorithm, SignatureScheme};

#[derive(Debug)]
pub struct Ed25519SigningKey {
    key: Arc<ed25519_dalek::SigningKey>,
    scheme: SignatureScheme,
}

impl Ed25519SigningKey {
    /// Makes a new `Ed25519SigningKey` from a DER encoding in PKCS#8 format.
    pub(crate) fn new(der: &PrivatePkcs8KeyDer<'_>) -> Result<Self, rustls::Error> {
        let key =
            ed25519_dalek::SigningKey::from_pkcs8_der(der.secret_pkcs8_der()).map_err(|e| {
                rustls::Error::General(format!("failed to parse Ed25519 private key: {e}"))
            })?;
        Ok(Self {
            key: Arc::new(key),
            scheme: SignatureScheme::ED25519,
        })
    }
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) {
            Some(Box::new(super::GenericSigner {
                _marker: PhantomData,
                key: self.key.clone(),
                scheme: self.scheme,
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let key = self.key.verifying_key();
        Some(public_key_to_spki(&alg_id::ED25519, key.as_bytes()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}
