use alloc::boxed::Box;
use alloc::format;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

#[cfg(feature = "ml-dsa")]
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87};
use pkcs8::DecodePrivateKey;
#[cfg(feature = "ml-dsa")]
use pki_types::AlgorithmIdentifier;
use pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer, alg_id};
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, Pss};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::{RandomizedSigner, Signer as _};

use crate::webpki_algs::signature::RSA_MIN_MODULUS_BITS;

#[cfg(feature = "ml-dsa")]
mod composite;

#[cfg(feature = "ml-dsa")]
pub use self::composite::MlDsa65Ed25519SigningKey;

/// Parse `der` as any supported key encoding/type, returning
/// the first which works.
///
/// # Errors
///
/// Returns an error if the key couldn't be decoded.
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    if let Ok(rsa) = RsaSigningKey::new(der) {
        return Ok(Arc::new(rsa));
    }

    if let Ok(ecdsa) = any_ecdsa_type(der) {
        return Ok(ecdsa);
    }

    if let PrivateKeyDer::Pkcs8(pkcs8) = der {
        if let Ok(eddsa) = any_eddsa_type(pkcs8) {
            return Ok(eddsa);
        }

        #[cfg(feature = "ml-dsa")]
        if let Ok(pqdsa) = PqdsaSigningKey::from_pkcs8(pkcs8) {
            return Ok(Arc::new(pqdsa));
        }

        // Absent from the reference: the composite ML-DSA-65 and Ed25519 key of RFC 10073.
        #[cfg(feature = "ml-dsa")]
        if let Ok(composite) = MlDsa65Ed25519SigningKey::try_from(der) {
            return Ok(Arc::new(composite));
        }
    }

    Err(Error::General(
        "failed to parse private key as RSA, ECDSA, or EdDSA".into(),
    ))
}

/// Parse `der` as any ECDSA key type, returning the first which works.
///
/// Both SEC1 (PEM section starting with 'BEGIN EC PRIVATE KEY') and PKCS8
/// (PEM section starting with 'BEGIN PRIVATE KEY') encodings are supported.
///
/// # Errors
///
/// Returns an error if the key couldn't be decoded.
pub fn any_ecdsa_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    if let Ok(ecdsa_p256) = EcdsaSigningKey::new(der, SignatureScheme::ECDSA_NISTP256_SHA256) {
        return Ok(Arc::new(ecdsa_p256));
    }

    if let Ok(ecdsa_p384) = EcdsaSigningKey::new(der, SignatureScheme::ECDSA_NISTP384_SHA384) {
        return Ok(Arc::new(ecdsa_p384));
    }

    if let Ok(ecdsa_p521) = EcdsaSigningKey::new(der, SignatureScheme::ECDSA_NISTP521_SHA512) {
        return Ok(Arc::new(ecdsa_p521));
    }

    Err(Error::General(
        "failed to parse ECDSA private key as PKCS#8 or SEC1".into(),
    ))
}

/// Parse `der` as any EdDSA key type, returning the first which works.
///
/// Note that, at the time of writing, Ed25519 does not have wide support
/// in browsers.  It is also not supported by the WebPKI, because the
/// CA/Browser Forum Baseline Requirements do not support it for publicly
/// trusted certificates.
///
/// # Errors
///
/// Returns an error if the key couldn't be decoded.
pub fn any_eddsa_type(der: &PrivatePkcs8KeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    // TODO: Add support for Ed448
    Ok(Arc::new(Ed25519SigningKey::new(
        der,
        SignatureScheme::ED25519,
    )?))
}

/// A `SigningKey` for RSA-PKCS1 or RSA-PSS.
///
/// This is used by the test suite, so it must be `pub`, but it isn't part of
/// the public, stable, API.
#[doc(hidden)]
pub struct RsaSigningKey {
    key: Arc<rsa::PrivateKey>,
}

static ALL_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

impl RsaSigningKey {
    /// Make a new [`RsaSigningKey`] from a DER encoding, in either PKCS#1 or PKCS#8 format.
    ///
    /// # Errors
    ///
    /// Returns an error if the key couldn't be decoded or is below 2048 bits.
    pub fn new(der: &PrivateKeyDer<'_>) -> Result<Self, Error> {
        let key_pair = match der {
            PrivateKeyDer::Pkcs1(pkcs1) => {
                rsa::PrivateKey::from_pkcs1_der(pkcs1.secret_pkcs1_der()).map_err(|e| e.to_string())
            }
            PrivateKeyDer::Pkcs8(pkcs8) => {
                rsa::PrivateKey::from_pkcs8_der(pkcs8.secret_pkcs8_der()).map_err(|e| e.to_string())
            }
            _ => {
                return Err(Error::General(
                    "failed to parse RSA private key as either PKCS#1 or PKCS#8".into(),
                ));
            }
        }
        .map_err(|key_rejected| {
            Error::General(format!("failed to parse RSA private key: {key_rejected}"))
        })?;

        // aws-lc-rs refuses a modulus below 2048 bits while parsing, and the rsa crate does not.
        if key_pair.n().bit_width() < RSA_MIN_MODULUS_BITS {
            return Err(Error::General(
                "RSA keys below 2048 bits are not supported".into(),
            ));
        }

        Ok(Self {
            key: Arc::new(key_pair),
        })
    }
}

impl SigningKey for RsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        ALL_RSA_SCHEMES
            .iter()
            .find(|scheme| offered.contains(scheme))
            .map(|scheme| RsaSigner::new(self.key.clone(), *scheme))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let public_key = self.key.to_public_key().to_pkcs1_der().ok()?;
        Some(public_key_to_spki(
            &alg_id::RSA_ENCRYPTION,
            public_key.as_bytes(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

impl Debug for RsaSigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

struct RsaSigner {
    key: Arc<rsa::PrivateKey>,
    scheme: SignatureScheme,
}

impl RsaSigner {
    #[allow(clippy::new_ret_no_self)]
    fn new(key: Arc<rsa::PrivateKey>, scheme: SignatureScheme) -> Box<dyn Signer> {
        Box::new(Self { key, scheme })
    }
}

impl Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = getrandom::SysRng;
        // `Pss::new` takes a salt as long as the digest, as RFC 8446, section 4.2.3 requires.
        let sig = match self.scheme {
            SignatureScheme::RSA_PKCS1_SHA256 => self.key.sign_with_rng(
                &mut rng,
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(message),
            ),
            SignatureScheme::RSA_PKCS1_SHA384 => self.key.sign_with_rng(
                &mut rng,
                Pkcs1v15Sign::new::<Sha384>(),
                &Sha384::digest(message),
            ),
            SignatureScheme::RSA_PKCS1_SHA512 => self.key.sign_with_rng(
                &mut rng,
                Pkcs1v15Sign::new::<Sha512>(),
                &Sha512::digest(message),
            ),
            SignatureScheme::RSA_PSS_SHA256 => {
                self.key
                    .sign_with_rng(&mut rng, Pss::<Sha256>::new(), &Sha256::digest(message))
            }
            SignatureScheme::RSA_PSS_SHA384 => {
                self.key
                    .sign_with_rng(&mut rng, Pss::<Sha384>::new(), &Sha384::digest(message))
            }
            SignatureScheme::RSA_PSS_SHA512 => {
                self.key
                    .sign_with_rng(&mut rng, Pss::<Sha512>::new(), &Sha512::digest(message))
            }
            _ => Err(rsa::Error::InvalidPaddingScheme),
        };

        sig.map_err(|_| Error::General("signing failed".to_string()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl Debug for RsaSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// A SigningKey that uses exactly one TLS-level SignatureScheme
/// and one signing key type of the RustCrypto crates.
///
/// Compare this to RsaSigningKey, which for a particular key is
/// willing to sign with several algorithms.  This is quite poor
/// cryptography practice, but is necessary because a given RSA key
/// is expected to work in TLS1.2 (PKCS#1 signatures) and TLS1.3
/// (PSS signatures) -- nobody is willing to obtain certificates for
/// different protocol versions.
///
/// Currently this is only implemented for ECDSA keys.
struct EcdsaSigningKey {
    key: Arc<EcdsaKey>,
    scheme: SignatureScheme,
}

impl EcdsaSigningKey {
    /// Make a new [`EcdsaSigningKey`] from a DER encoding in PKCS#8 or SEC1
    /// format, expecting a key usable with precisely the given signature scheme.
    fn new(der: &PrivateKeyDer<'_>, scheme: SignatureScheme) -> Result<Self, ()> {
        let key_pair = match der {
            PrivateKeyDer::Sec1(sec1) => EcdsaKey::from_sec1_der(scheme, sec1.secret_sec1_der())?,
            PrivateKeyDer::Pkcs8(pkcs8) => {
                EcdsaKey::from_pkcs8_der(scheme, pkcs8.secret_pkcs8_der())?
            }
            _ => return Err(()),
        };

        Ok(Self {
            key: Arc::new(key_pair),
            scheme,
        })
    }
}

impl SigningKey for EcdsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) {
            Some(Box::new(EcdsaSigner {
                key: self.key.clone(),
                scheme: self.scheme,
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let id = match self.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => alg_id::ECDSA_P256,
            SignatureScheme::ECDSA_NISTP384_SHA384 => alg_id::ECDSA_P384,
            SignatureScheme::ECDSA_NISTP521_SHA512 => alg_id::ECDSA_P521,
            _ => unreachable!(),
        };

        Some(public_key_to_spki(&id, self.key.public_key()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Debug for EcdsaSigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaSigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

struct EcdsaSigner {
    key: Arc<EcdsaKey>,
    scheme: SignatureScheme,
}

impl Signer for EcdsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = getrandom::SysRng;
        self.key
            .sign(&mut rng, message)
            .map_err(|_| Error::General("signing failed".into()))
            .map(|sig| sig.as_ref().into())
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl Debug for EcdsaSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// An ECDSA signing key, held in the RustCrypto type of its curve.
enum EcdsaKey {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

impl EcdsaKey {
    fn from_pkcs8_der(scheme: SignatureScheme, der: &[u8]) -> Result<Self, ()> {
        let key = match scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => {
                p256::ecdsa::SigningKey::from_pkcs8_der(der).map(Self::P256)
            }
            SignatureScheme::ECDSA_NISTP384_SHA384 => {
                p384::ecdsa::SigningKey::from_pkcs8_der(der).map(Self::P384)
            }
            SignatureScheme::ECDSA_NISTP521_SHA512 => {
                p521::ecdsa::SigningKey::from_pkcs8_der(der).map(Self::P521)
            }
            _ => return Err(()),
        };
        key.map_err(|_| ())
    }

    /// Decodes a SEC1 `ECPrivateKey`, refusing one whose curve or public key disagree.
    fn from_sec1_der(scheme: SignatureScheme, der: &[u8]) -> Result<Self, ()> {
        let key = sec1::EcPrivateKey::try_from(der).map_err(|_| ())?;
        let key = match scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => {
                p256::SecretKey::try_from(key).map(|key| Self::P256(key.into()))
            }
            SignatureScheme::ECDSA_NISTP384_SHA384 => {
                p384::SecretKey::try_from(key).map(|key| Self::P384(key.into()))
            }
            SignatureScheme::ECDSA_NISTP521_SHA512 => {
                p521::SecretKey::try_from(key).map(|key| Self::P521(key.into()))
            }
            _ => return Err(()),
        };
        key.map_err(|_| ())
    }

    /// Returns the public key as an uncompressed point.
    fn public_key(&self) -> Box<[u8]> {
        match self {
            Self::P256(key) => Box::from(key.verifying_key().to_sec1_point(false).as_bytes()),
            Self::P384(key) => Box::from(key.verifying_key().to_sec1_point(false).as_bytes()),
            Self::P521(key) => Box::from(key.verifying_key().to_sec1_point(false).as_bytes()),
        }
    }

    /// Signs `message` with the curve's digest, in the ASN.1 encoding.
    fn sign(
        &self,
        rng: &mut getrandom::SysRng,
        message: &[u8],
    ) -> Result<Box<[u8]>, signature::Error> {
        match self {
            Self::P256(key) => {
                let sig: p256::ecdsa::DerSignature = key.try_sign_with_rng(rng, message)?;
                Ok(sig.to_bytes())
            }
            Self::P384(key) => {
                let sig: p384::ecdsa::DerSignature = key.try_sign_with_rng(rng, message)?;
                Ok(sig.to_bytes())
            }
            Self::P521(key) => {
                let sig: p521::ecdsa::DerSignature = key.try_sign_with_rng(rng, message)?;
                Ok(sig.to_bytes())
            }
        }
    }
}

#[cfg(feature = "ml-dsa")]
pub(crate) struct PqdsaSigningKey {
    kind: PqdsaKeyKind,
    inner: Arc<MlDsaKey>,
}

#[cfg(feature = "ml-dsa")]
impl PqdsaSigningKey {
    pub(crate) fn from_pkcs8(pkcs8: &PrivatePkcs8KeyDer<'_>) -> Result<Self, Error> {
        for kind in PqdsaKeyKind::iter() {
            let Ok(key_pair) = MlDsaKey::from_pkcs8_der(kind, pkcs8.secret_pkcs8_der()) else {
                continue;
            };

            return Ok(Self {
                kind,
                inner: Arc::new(key_pair),
            });
        }

        Err(Error::General(
            "failed to parse private key as ML-DSA".into(),
        ))
    }
}

#[cfg(feature = "ml-dsa")]
impl SigningKey for PqdsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if !offered.contains(&self.kind.scheme()) {
            return None;
        }

        Some(Box::new(PqdsaSigner {
            key: self.inner.clone(),
            kind: self.kind,
        }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(
            &self.kind.alg_id(),
            self.inner.public_key(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

#[cfg(feature = "ml-dsa")]
impl Debug for PqdsaSigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqdsaSigningKey")
            .field("scheme", &self.kind.scheme())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "ml-dsa")]
struct PqdsaSigner {
    key: Arc<MlDsaKey>,
    kind: PqdsaKeyKind,
}

#[cfg(feature = "ml-dsa")]
impl Signer for PqdsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = getrandom::SysRng;
        self.key
            .sign(&mut rng, message)
            .map_err(|_| Error::General("signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.kind.scheme()
    }
}

#[cfg(feature = "ml-dsa")]
impl Debug for PqdsaSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqdsaSigner")
            .field("scheme", &self.kind.scheme())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "ml-dsa")]
#[derive(Clone, Copy)]
enum PqdsaKeyKind {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

#[cfg(feature = "ml-dsa")]
impl PqdsaKeyKind {
    fn iter() -> impl Iterator<Item = Self> {
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87].into_iter()
    }

    fn scheme(&self) -> SignatureScheme {
        match self {
            Self::MlDsa44 => SignatureScheme::ML_DSA_44,
            Self::MlDsa65 => SignatureScheme::ML_DSA_65,
            Self::MlDsa87 => SignatureScheme::ML_DSA_87,
        }
    }

    fn alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::MlDsa44 => alg_id::ML_DSA_44,
            Self::MlDsa65 => alg_id::ML_DSA_65,
            Self::MlDsa87 => alg_id::ML_DSA_87,
        }
    }
}

/// An ML-DSA signing key, held in the RustCrypto type of its parameter set.
#[cfg(feature = "ml-dsa")]
enum MlDsaKey {
    MlDsa44(Box<ExpandedSigningKey<MlDsa44>>),
    MlDsa65(Box<ExpandedSigningKey<MlDsa65>>),
    MlDsa87(Box<ExpandedSigningKey<MlDsa87>>),
}

#[cfg(feature = "ml-dsa")]
impl MlDsaKey {
    /// Decodes a PKCS#8 key in the seed form, the only form the ml-dsa crate decodes.
    fn from_pkcs8_der(kind: PqdsaKeyKind, der: &[u8]) -> Result<Self, pkcs8::Error> {
        let key = match kind {
            PqdsaKeyKind::MlDsa44 => {
                Self::MlDsa44(Box::new(ExpandedSigningKey::from_pkcs8_der(der)?))
            }
            PqdsaKeyKind::MlDsa65 => {
                Self::MlDsa65(Box::new(ExpandedSigningKey::from_pkcs8_der(der)?))
            }
            PqdsaKeyKind::MlDsa87 => {
                Self::MlDsa87(Box::new(ExpandedSigningKey::from_pkcs8_der(der)?))
            }
        };
        Ok(key)
    }

    fn public_key(&self) -> Box<[u8]> {
        match self {
            Self::MlDsa44(key) => Box::from(key.verifying_key().encode().as_slice()),
            Self::MlDsa65(key) => Box::from(key.verifying_key().encode().as_slice()),
            Self::MlDsa87(key) => Box::from(key.verifying_key().encode().as_slice()),
        }
    }

    /// Signs `message` hedged, with the empty context draft-ietf-tls-mldsa requires.
    fn sign(
        &self,
        rng: &mut getrandom::SysRng,
        message: &[u8],
    ) -> Result<Vec<u8>, signature::Error> {
        match self {
            Self::MlDsa44(key) => key
                .sign_randomized(message, &[], rng)
                .map(|sig| sig.encode().to_vec()),
            Self::MlDsa65(key) => key
                .sign_randomized(message, &[], rng)
                .map(|sig| sig.encode().to_vec()),
            Self::MlDsa87(key) => key
                .sign_randomized(message, &[], rng)
                .map(|sig| sig.encode().to_vec()),
        }
    }
}

/// A SigningKey that uses exactly one TLS-level SignatureScheme
/// and one signing key type of the RustCrypto crates.
///
/// Compare this to RsaSigningKey, which for a particular key is
/// willing to sign with several algorithms.  This is quite poor
/// cryptography practice, but is necessary because a given RSA key
/// is expected to work in TLS1.2 (PKCS#1 signatures) and TLS1.3
/// (PSS signatures) -- nobody is willing to obtain certificates for
/// different protocol versions.
///
/// Currently this is only implemented for Ed25519 keys.
struct Ed25519SigningKey {
    key: Arc<ed25519_dalek::SigningKey>,
    scheme: SignatureScheme,
}

impl Ed25519SigningKey {
    /// Make a new `Ed25519SigningKey` from a DER encoding in PKCS#8 format,
    /// expecting a key usable with precisely the given signature scheme.
    fn new(der: &PrivatePkcs8KeyDer<'_>, scheme: SignatureScheme) -> Result<Self, Error> {
        match ed25519_dalek::SigningKey::from_pkcs8_der(der.secret_pkcs8_der()) {
            Ok(key_pair) => Ok(Self {
                key: Arc::new(key_pair),
                scheme,
            }),
            Err(e) => Err(Error::General(format!(
                "failed to parse Ed25519 private key: {e}"
            ))),
        }
    }
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) {
            Some(Box::new(Ed25519Signer {
                key: self.key.clone(),
                scheme: self.scheme,
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(
            &alg_id::ED25519,
            self.key.verifying_key().as_bytes(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

struct Ed25519Signer {
    key: Arc<ed25519_dalek::SigningKey>,
    scheme: SignatureScheme,
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.key
            .try_sign(message)
            .map(|sig| sig.to_bytes().into())
            .map_err(|_| Error::General("signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl Debug for Ed25519Signer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}
