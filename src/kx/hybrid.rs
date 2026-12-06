#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec::Vec};

use crypto_common::Generate;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Decapsulate, Key, KeyExport};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize;

use super::X25519;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;
const X25519_LEN: usize = 32;

#[derive(Debug)]
pub struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = X25519.start()?;
        let decapsulation_key =
            <DecapsulationKey as Generate>::try_generate_from_rng(&mut getrandom::SysRng)
                .map_err(|_| Error::FailedToGetRandomBytes)?;
        let encapsulation_key = decapsulation_key.encapsulation_key().to_bytes();
        let pub_key = [encapsulation_key.as_slice(), classical.pub_key()].concat();
        Ok(Box::new(X25519MlKem768KeyExchange {
            classical,
            decapsulation_key: Box::new(decapsulation_key),
            pub_key,
        }))
    }

    // The server encapsulates to the client's key, so its share depends on the client's share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (encapsulation_key, classical_share) = split(client_share, ENCAPSULATION_KEY_LEN)?;
        // FIPS 203, section 7.2: `new` refuses a key with a coefficient outside [0, q).
        let encapsulation_key = Key::<EncapsulationKey>::try_from(encapsulation_key)
            .ok()
            .and_then(|key| EncapsulationKey::new(&key).ok())
            .ok_or(PeerMisbehaved::InvalidKeyShare)?;
        let classical = X25519.start_and_complete(classical_share)?;
        // `encapsulate` would panic if the system generator failed.
        let mut randomness = B32::try_generate_from_rng(&mut getrandom::SysRng)
            .map_err(|_| Error::FailedToGetRandomBytes)?;

        let (ciphertext, mut shared_key) = encapsulation_key.encapsulate_deterministic(&randomness);
        let secret = [shared_key.as_slice(), classical.secret.secret_bytes()].concat();
        randomness.zeroize();
        shared_key.zeroize();
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice(), &classical.pub_key].concat(),
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

pub struct X25519MlKem768KeyExchange {
    classical: Box<dyn ActiveKeyExchange>,
    decapsulation_key: Box<DecapsulationKey>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for X25519MlKem768KeyExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, classical_share) = split(peer, CIPHERTEXT_LEN)?;
        let ciphertext =
            Ciphertext::try_from(ciphertext).map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let classical = self.classical.complete(classical_share)?;

        let mut shared_key = self.decapsulation_key.decapsulate(&ciphertext);
        let secret = [shared_key.as_slice(), classical.secret_bytes()].concat();
        shared_key.zeroize();
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        X25519MlKem768.name()
    }
}

fn split(share: &[u8], ml_kem_len: usize) -> Result<(&[u8], &[u8]), Error> {
    share
        .split_at_checked(ml_kem_len)
        .filter(|(_, classical)| classical.len() == X25519_LEN)
        .ok_or_else(|| PeerMisbehaved::InvalidKeyShare.into())
}
