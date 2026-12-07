#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec::Vec};

use crypto_common::Generate;
use ml_kem::{B32, Decapsulate, Key, KeyExport};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, ProtocolVersion};
use zeroize::Zeroize;

use super::INVALID_KEY_SHARE;

macro_rules! impl_mlkem {
    ($group:ident, $active:ident, $module:ident, $name:expr) => {
        #[derive(Debug)]
        pub(crate) struct $group;

        impl SupportedKxGroup for $group {
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
                let decaps_key =
                    <ml_kem::$module::DecapsulationKey as Generate>::try_generate_from_rng(
                        &mut getrandom::SysRng,
                    )
                    .map_err(|_| Error::FailedToGetRandomBytes)?;
                let encaps_key_bytes = decaps_key.encapsulation_key().to_bytes().to_vec();

                Ok(Box::new($active {
                    decaps_key: Box::new(decaps_key),
                    encaps_key_bytes,
                }))
            }

            fn start_and_complete(
                &self,
                client_share: &[u8],
            ) -> Result<CompletedKeyExchange, Error> {
                // FIPS 203, section 7.2: `new` refuses a key with a coefficient outside [0, q).
                let encaps_key = Key::<ml_kem::$module::EncapsulationKey>::try_from(client_share)
                    .ok()
                    .and_then(|key| ml_kem::$module::EncapsulationKey::new(&key).ok())
                    .ok_or(INVALID_KEY_SHARE)?;
                // `encapsulate` would panic if the system generator failed.
                let mut randomness = B32::try_generate_from_rng(&mut getrandom::SysRng)
                    .map_err(|_| Error::FailedToGetRandomBytes)?;

                let (ciphertext, mut shared_secret) =
                    encaps_key.encapsulate_deterministic(&randomness);
                let secret = SharedSecret::from(shared_secret.as_slice());
                randomness.zeroize();
                shared_secret.zeroize();

                Ok(CompletedKeyExchange {
                    group: self.name(),
                    pub_key: Vec::from(ciphertext.as_slice()),
                    secret,
                })
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn name(&self) -> NamedGroup {
                $name
            }

            fn usable_for_version(&self, version: ProtocolVersion) -> bool {
                version == ProtocolVersion::TLSv1_3
            }
        }

        struct $active {
            decaps_key: Box<ml_kem::$module::DecapsulationKey>,
            encaps_key_bytes: Vec<u8>,
        }

        impl ActiveKeyExchange for $active {
            // The received 'peer_pub_key' is actually the ML-KEM ciphertext,
            // which when decapsulated with our `decaps_key` produces the shared
            // secret.
            fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
                let ciphertext = ml_kem::$module::Ciphertext::try_from(peer_pub_key)
                    .map_err(|_| INVALID_KEY_SHARE)?;
                let mut shared_secret = self.decaps_key.decapsulate(&ciphertext);
                let secret = SharedSecret::from(shared_secret.as_slice());
                shared_secret.zeroize();
                Ok(secret)
            }

            fn pub_key(&self) -> &[u8] {
                &self.encaps_key_bytes
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn group(&self) -> NamedGroup {
                $name
            }
        }
    };
}

impl_mlkem!(
    MlKem768Group,
    ActiveMlKem768,
    ml_kem_768,
    NamedGroup::MLKEM768
);
impl_mlkem!(
    MlKem1024Group,
    ActiveMlKem1024,
    ml_kem_1024,
    NamedGroup::MLKEM1024
);
