#[cfg(feature = "alloc")]
use alloc::{boxed::Box, format, sync::Arc, vec::Vec};

use ml_dsa::{ExpandedSigningKey, MlDsa65};
use pkcs8::PrivateKeyInfoRef;
use pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use signature::Signer as _;
use zeroize::Zeroizing;

use crate::composite::{ALG_ID, LABEL, MLDSA65_ED25519_SHA512, message_representative};

const SEED_LEN: usize = 32;

#[derive(Debug)]
struct Components {
    ml_dsa: ExpandedSigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
}

/// A key of `id-MLDSA65-Ed25519-SHA512` (RFC 10073).
#[derive(Debug)]
pub struct MlDsa65Ed25519SigningKey(Arc<Components>);

impl TryFrom<&PrivateKeyDer<'_>> for MlDsa65Ed25519SigningKey {
    type Error = Error;

    fn try_from(der: &PrivateKeyDer<'_>) -> Result<Self, Self::Error> {
        let PrivateKeyDer::Pkcs8(der) = der else {
            return Err(Error::General(
                "composite ML-DSA supports PKCS#8 keys only".into(),
            ));
        };
        let info = PrivateKeyInfoRef::try_from(der.secret_pkcs8_der()).map_err(|e| {
            Error::General(format!(
                "failed to decode composite ML-DSA private key: {e}"
            ))
        })?;
        if info.algorithm.oid.as_bytes() != ALG_ID.as_ref().get(2..).unwrap_or_default()
            || info.algorithm.parameters.is_some()
        {
            return Err(Error::General("not a composite ML-DSA private key".into()));
        }

        // RFC 10073, Section 4.2: the ML-DSA seed, then the raw Ed25519 private key.
        let malformed = || Error::General("malformed composite ML-DSA private key".into());
        let (ml_dsa_seed, ed25519_seed) = info
            .private_key
            .as_bytes()
            .split_at_checked(SEED_LEN)
            .ok_or_else(malformed)?;
        let ml_dsa_seed: Zeroizing<[u8; SEED_LEN]> =
            Zeroizing::new(ml_dsa_seed.try_into().map_err(|_| malformed())?);
        let ed25519_seed: Zeroizing<[u8; SEED_LEN]> =
            Zeroizing::new(ed25519_seed.try_into().map_err(|_| malformed())?);

        Ok(Self(Arc::new(Components {
            ml_dsa: ExpandedSigningKey::from_seed(&(*ml_dsa_seed).into()),
            ed25519: ed25519_dalek::SigningKey::from_bytes(&ed25519_seed),
        })))
    }
}

impl SigningKey for MlDsa65Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&MLDSA65_ED25519_SHA512)
            .then(|| Box::new(MlDsa65Ed25519Signer(self.0.clone())) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let mut public_key = self.0.ml_dsa.verifying_key().encode().to_vec();
        public_key.extend_from_slice(self.0.ed25519.verifying_key().as_bytes());
        Some(public_key_to_spki(&ALG_ID, public_key))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

#[derive(Debug)]
struct MlDsa65Ed25519Signer(Arc<Components>);

impl Signer for MlDsa65Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let representative = message_representative(message);
        // The ML-DSA component signs in the hedged variant, with the label as its context.
        let ml_dsa_signature = self
            .0
            .ml_dsa
            .sign_randomized(&representative, LABEL, &mut getrandom::SysRng)
            .map_err(|_| Error::General("signing failed".into()))?;
        let ed25519_signature = self
            .0
            .ed25519
            .try_sign(&representative)
            .map_err(|_| Error::General("signing failed".into()))?;

        let mut signature = ml_dsa_signature.encode().to_vec();
        signature.extend_from_slice(&ed25519_signature.to_bytes());
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        MLDSA65_ED25519_SHA512
    }
}
