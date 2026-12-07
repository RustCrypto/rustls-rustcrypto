use alloc::boxed::Box;
use alloc::vec::Vec;

use crypto_common::Generate;
use ml_kem::{B32, Decapsulate, Key, KeyExport, ml_kem_768, ml_kem_1024};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, ProtocolVersion};
use zeroize::Zeroize;

use super::INVALID_KEY_SHARE;

/// The parameter sets, each a type of its own in the `ml-kem` crate.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Algorithm {
    MlKem768,
    MlKem1024,
}

enum DecapsulationKey {
    MlKem768(Box<ml_kem_768::DecapsulationKey>),
    MlKem1024(Box<ml_kem_1024::DecapsulationKey>),
}

#[derive(Debug)]
pub(crate) struct MlKem {
    pub(crate) alg: Algorithm,
    pub(crate) group: NamedGroup,
}

impl SupportedKxGroup for MlKem {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        macro_rules! generate {
            ($module:ident, $variant:ident) => {{
                let decaps_key = <$module::DecapsulationKey as Generate>::try_generate_from_rng(
                    &mut getrandom::SysRng,
                )
                .map_err(|_| Error::General("key generation failed".into()))?;

                let pub_key_bytes = decaps_key.encapsulation_key().to_bytes();

                (
                    DecapsulationKey::$variant(Box::new(decaps_key)),
                    Vec::from(pub_key_bytes.as_slice()),
                )
            }};
        }
        let (decaps_key, encaps_key_bytes) = match self.alg {
            Algorithm::MlKem768 => generate!(ml_kem_768, MlKem768),
            Algorithm::MlKem1024 => generate!(ml_kem_1024, MlKem1024),
        };

        Ok(Box::new(Active {
            decaps_key,
            encaps_key_bytes,
            group: self.group,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        // `encapsulate` of the `ml-kem` crate panics if the system generator fails, so the
        // randomness is drawn here.
        let mut randomness = B32::try_generate_from_rng(&mut getrandom::SysRng)
            .map_err(|_| Error::FailedToGetRandomBytes)?;

        macro_rules! encapsulate {
            ($module:ident) => {{
                // FIPS 203, section 7.2: `new` refuses a key with a coefficient outside [0, q).
                let encaps_key = Key::<$module::EncapsulationKey>::try_from(client_share)
                    .ok()
                    .and_then(|key| $module::EncapsulationKey::new(&key).ok())
                    .ok_or(INVALID_KEY_SHARE)?;

                let (ciphertext, mut shared_secret) =
                    encaps_key.encapsulate_deterministic(&randomness);

                let secret = SharedSecret::from(shared_secret.as_slice());
                shared_secret.zeroize();
                (Vec::from(ciphertext.as_slice()), secret)
            }};
        }
        let (pub_key, secret) = match self.alg {
            Algorithm::MlKem768 => encapsulate!(ml_kem_768),
            Algorithm::MlKem1024 => encapsulate!(ml_kem_1024),
        };
        randomness.zeroize();

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.group
    }

    fn fips(&self) -> bool {
        crate::fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    decaps_key: DecapsulationKey,
    encaps_key_bytes: Vec<u8>,
    group: NamedGroup,
}

impl ActiveKeyExchange for Active {
    // The received 'peer_pub_key' is actually the ML-KEM ciphertext,
    // which when decapsulated with our `decaps_key` produces the shared
    // secret.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        macro_rules! decapsulate {
            ($module:ident, $decaps_key:ident) => {{
                let ciphertext =
                    $module::Ciphertext::try_from(peer_pub_key).map_err(|_| INVALID_KEY_SHARE)?;
                let mut shared_secret = $decaps_key.decapsulate(&ciphertext);

                let secret = SharedSecret::from(shared_secret.as_slice());
                shared_secret.zeroize();
                secret
            }};
        }
        Ok(match &self.decaps_key {
            DecapsulationKey::MlKem768(decaps_key) => decapsulate!(ml_kem_768, decaps_key),
            DecapsulationKey::MlKem1024(decaps_key) => decapsulate!(ml_kem_1024, decaps_key),
        })
    }

    fn pub_key(&self) -> &[u8] {
        &self.encaps_key_bytes
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}
