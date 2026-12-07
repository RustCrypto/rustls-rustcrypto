#[cfg(feature = "alloc")]
use alloc::{boxed::Box, format, sync::Arc};
use core::fmt::Debug;
use core::marker::PhantomData;

use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature};
use pkcs8::DecodePrivateKey;
use pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

#[derive(Debug)]
pub(crate) struct MlDsaSigningKey<P: MlDsaParams> {
    key: Arc<ExpandedSigningKey<P>>,
    scheme: SignatureScheme,
}

impl<P> MlDsaSigningKey<P>
where
    P: MlDsaParams,
    ExpandedSigningKey<P>: DecodePrivateKey,
{
    fn from_pkcs8(der: &PrivateKeyDer<'_>, scheme: SignatureScheme) -> Result<Self, Error> {
        let PrivateKeyDer::Pkcs8(der) = der else {
            return Err(Error::General("ML-DSA supports PKCS#8 keys only".into()));
        };
        let key = ExpandedSigningKey::<P>::from_pkcs8_der(der.secret_pkcs8_der())
            .map_err(|e| Error::General(format!("failed to decode ML-DSA private key: {e}")))?;
        Ok(Self {
            key: Arc::new(key),
            scheme,
        })
    }
}

impl<P> SigningKey for MlDsaSigningKey<P>
where
    P: MlDsaParams + Debug + Send + Sync + 'static,
{
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // The randomized signer is the hedged variant of FIPS 204 with an empty context.
        offered.contains(&self.scheme).then(|| {
            Box::new(super::GenericRandomizedSigner::<Signature<P>, _> {
                _marker: PhantomData,
                key: self.key.clone(),
                scheme: self.scheme,
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let id = match self.scheme {
            SignatureScheme::ML_DSA_44 => alg_id::ML_DSA_44,
            SignatureScheme::ML_DSA_65 => alg_id::ML_DSA_65,
            SignatureScheme::ML_DSA_87 => alg_id::ML_DSA_87,
            _ => return None,
        };
        Some(public_key_to_spki(&id, self.key.verifying_key().encode()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

pub(crate) fn any_mldsa_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    MlDsaSigningKey::<MlDsa44>::from_pkcs8(der, SignatureScheme::ML_DSA_44)
        .map(|key| Arc::new(key) as _)
        .or_else(|_| {
            MlDsaSigningKey::<MlDsa65>::from_pkcs8(der, SignatureScheme::ML_DSA_65)
                .map(|key| Arc::new(key) as _)
        })
        .or_else(|_| {
            MlDsaSigningKey::<MlDsa87>::from_pkcs8(der, SignatureScheme::ML_DSA_87)
                .map(|key| Arc::new(key) as _)
        })
}
