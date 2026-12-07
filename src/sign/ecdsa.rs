#[cfg(feature = "alloc")]
use alloc::{boxed::Box, format, sync::Arc};
use core::marker::PhantomData;

use der::Decode;
use paste::paste;
use pkcs8::DecodePrivateKey;
use pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
use rustls::sign::{SigningKey, public_key_to_spki};
use rustls::{SignatureAlgorithm, SignatureScheme};

macro_rules! impl_ecdsa {
    ($name: ident, $scheme: expr, $alg_id: expr, $signing_key: ty, $signature: ty) => {
        paste! {
            #[derive(Debug)]
            pub struct [<EcdsaSigningKey $name>] {
                key:    Arc<$signing_key>,
                scheme: SignatureScheme,
            }

            impl TryFrom<&PrivateKeyDer<'_>> for [<EcdsaSigningKey $name>] {
                type Error = rustls::Error;

                fn try_from(value: &PrivateKeyDer<'_>) -> Result<Self, Self::Error> {
                    let pkey = match value {
                        PrivateKeyDer::Pkcs8(der) => {
                            $signing_key::from_pkcs8_der(der.secret_pkcs8_der()).map_err(|e| format!("failed to decrypt private key: {e}"))
                        },
                        PrivateKeyDer::Pkcs1(_) => Err(format!("ECDSA does not support PKCS#1 key")),
                        PrivateKeyDer::Sec1(der) => {
                            sec1::EcPrivateKey::from_der(der.secret_sec1_der())
                                .map_err(|e| format!("failed to parse SEC1 EC private key: {e}"))
                                .and_then(|ec_key| {
                                    $signing_key::from_slice(ec_key.private_key)
                                        .map_err(|e| format!("failed to create signing key: {e}"))
                                })
                        },
                        _ => Err("not supported".into()),
                    };
                    pkey.map(|kp| {
                        Self {
                            key:    Arc::new(kp),
                            scheme: $scheme,
                        }
                    }).map_err(rustls::Error::General)
                }
            }

            impl SigningKey for [<EcdsaSigningKey $name>] {
                fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
                    if offered.contains(&self.scheme) {
                        Some(Box::new(super::GenericRandomizedSigner::<$signature, _> {
                            _marker: PhantomData,
                            key:     self.key.clone(),
                            scheme:  self.scheme,
                        }))
                    } else {
                        None
                    }
                }

                fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                    let point = self.key.verifying_key().to_sec1_point(false);
                    Some(public_key_to_spki(&$alg_id, point.as_bytes()))
                }

                fn algorithm(&self) -> SignatureAlgorithm {
                    SignatureAlgorithm::ECDSA
                }
            }
        }
    };
}

impl_ecdsa! {P256, SignatureScheme::ECDSA_NISTP256_SHA256, alg_id::ECDSA_P256, p256::ecdsa::SigningKey, p256::ecdsa::DerSignature}
impl_ecdsa! {P384, SignatureScheme::ECDSA_NISTP384_SHA384, alg_id::ECDSA_P384, p384::ecdsa::SigningKey, p384::ecdsa::DerSignature}
impl_ecdsa! {P521, SignatureScheme::ECDSA_NISTP521_SHA512, alg_id::ECDSA_P521, p521::ecdsa::SigningKey, p521::ecdsa::DerSignature}
