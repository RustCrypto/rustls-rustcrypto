use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

#[cfg(feature = "ml-dsa")]
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87};
use pkcs8::DecodePrivateKey;
#[cfg(feature = "ml-dsa")]
use pki_types::AlgorithmIdentifier;
use pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer, alg_id};
use rsa::BoxedUint;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{Pkcs1v15Sign, Pss};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::{RandomizedSigner, Signer as _};
use zeroize::Zeroizing;

use crate::verify::{RSA_MAX_MODULUS_BITS, RSA_MIN_MODULUS_BITS};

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
    /// Returns an error if the key couldn't be decoded or aws-lc-rs would refuse it.
    pub fn new(der: &PrivateKeyDer<'_>) -> Result<Self, Error> {
        let key_pair = match der {
            PrivateKeyDer::Pkcs1(pkcs1) => rsa_key_pair_from_der(pkcs1.secret_pkcs1_der()),
            PrivateKeyDer::Pkcs8(pkcs8) => rsa_key_pair_from_pkcs8(pkcs8.secret_pkcs8_der()),
            _ => {
                return Err(Error::General(
                    "failed to parse RSA private key as either PKCS#1 or PKCS#8".into(),
                ));
            }
        }
        .map_err(|key_rejected| {
            Error::General(format!("failed to parse RSA private key: {key_rejected}"))
        })?;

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

/// Parses a PKCS#8 RSA key, refusing what `aws_lc_rs::rsa::KeyPair::from_pkcs8` refuses.
fn rsa_key_pair_from_pkcs8(pkcs8: &[u8]) -> Result<rsa::PrivateKey, String> {
    let info = pkcs8::PrivateKeyInfoRef::try_from(pkcs8).map_err(|e| e.to_string())?;
    // The rsa crate also takes a key of type `id-RSASSA-PSS`.
    if info.algorithm.oid != rsa::pkcs1::ALGORITHM_OID {
        return Err("WrongAlgorithm".into());
    }
    // Checks the parameters of the algorithm identifier.
    rsa::PrivateKey::from_pkcs8_der(pkcs8).map_err(|e| e.to_string())?;
    rsa_key_pair_from_der(info.private_key.as_bytes())
}

/// Parses a PKCS#1 RSA key, refusing what `aws_lc_rs::rsa::KeyPair::from_der` refuses.
fn rsa_key_pair_from_der(pkcs1: &[u8]) -> Result<rsa::PrivateKey, String> {
    let key_pair = rsa::PrivateKey::from_pkcs1_der(pkcs1).map_err(|e| e.to_string())?;

    // The rsa crate bounds the modulus of a public key (1024 to 8192 bits) and of a key it
    // generates, and not of a private key it parses.
    let bits = key_pair.n().bit_width();
    if bits < RSA_MIN_MODULUS_BITS {
        return Err("TooSmall".into());
    }
    if bits > RSA_MAX_MODULUS_BITS {
        return Err("TooLarge".into());
    }

    // The rsa crate computes the CRT values and ignores the encoded ones.
    let encoded = rsa::pkcs1::RsaPrivateKeyRef::try_from(pkcs1).map_err(|e| e.to_string())?;
    let qinv = key_pair.qinv().map(|qinv| qinv.retrieve());
    let is_consistent = is_same_integer(key_pair.dp(), encoded.exponent1.as_bytes())
        && is_same_integer(key_pair.dq(), encoded.exponent2.as_bytes())
        && is_same_integer(qinv.as_ref(), encoded.coefficient.as_bytes());
    if !is_consistent {
        return Err("InconsistentComponents".into());
    }

    Ok(key_pair)
}

fn is_same_integer(computed: Option<&BoxedUint>, encoded: &[u8]) -> bool {
    let Some(computed) = computed else {
        return false;
    };
    let computed = Zeroizing::new(computed.to_be_bytes());
    let significant = |bytes: &[u8]| bytes.iter().skip_while(|&&b| b == 0).count();
    let computed = computed
        .len()
        .checked_sub(significant(&computed))
        .and_then(|start| computed.get(start..));
    let encoded = encoded
        .len()
        .checked_sub(significant(encoded))
        .and_then(|start| encoded.get(start..));
    computed.is_some() && computed == encoded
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use alloc::format;

    use pki_types::{PrivatePkcs1KeyDer, PrivateSec1KeyDer};

    use super::*;
    use pki_types::PrivateKeyDer;

    #[test]
    fn can_load_ecdsa_nistp256_pkcs8() {
        let key = PrivatePkcs8KeyDer::from(&include_bytes!("testdata/nistp256key.pkcs8.der")[..]);
        assert!(any_eddsa_type(&key).is_err());
        let key = PrivateKeyDer::Pkcs8(key);
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_ok());
    }

    #[test]
    fn can_load_ecdsa_nistp256_sec1() {
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            &include_bytes!("testdata/nistp256key.der")[..],
        ));
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_ok());
    }

    #[test]
    fn can_sign_ecdsa_nistp256() {
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            &include_bytes!("testdata/nistp256key.der")[..],
        ));

        let k = any_supported_type(&key).unwrap();
        assert_eq!(format!("{k:?}"), "EcdsaSigningKey { algorithm: ECDSA, .. }");
        assert_eq!(k.algorithm(), SignatureAlgorithm::ECDSA);

        assert!(
            k.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
                .is_none()
        );
        assert!(
            k.choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
                .is_none()
        );
        let s = k
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        assert_eq!(
            format!("{s:?}"),
            "EcdsaSigner { scheme: ECDSA_NISTP256_SHA256, .. }"
        );
        assert_eq!(s.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256);
        // nb. signature is variable length and asn.1-encoded
        assert!(s.sign(b"hello").unwrap().starts_with(&[0x30]));
    }

    #[test]
    fn can_load_ecdsa_nistp384_pkcs8() {
        let key = PrivatePkcs8KeyDer::from(&include_bytes!("testdata/nistp384key.pkcs8.der")[..]);
        assert!(any_eddsa_type(&key).is_err());
        let key = PrivateKeyDer::Pkcs8(key);
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_ok());
    }

    #[test]
    fn can_load_ecdsa_nistp384_sec1() {
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            &include_bytes!("testdata/nistp384key.der")[..],
        ));
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_ok());
    }

    #[test]
    fn can_sign_ecdsa_nistp384() {
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            &include_bytes!("testdata/nistp384key.der")[..],
        ));

        let k = any_supported_type(&key).unwrap();
        assert_eq!(format!("{k:?}"), "EcdsaSigningKey { algorithm: ECDSA, .. }");
        assert_eq!(k.algorithm(), SignatureAlgorithm::ECDSA);

        assert!(
            k.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
                .is_none()
        );
        assert!(
            k.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        let s = k
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .unwrap();
        assert_eq!(
            format!("{s:?}"),
            "EcdsaSigner { scheme: ECDSA_NISTP384_SHA384, .. }"
        );
        assert_eq!(s.scheme(), SignatureScheme::ECDSA_NISTP384_SHA384);
        // nb. signature is variable length and asn.1-encoded
        assert!(s.sign(b"hello").unwrap().starts_with(&[0x30]));
    }

    #[test]
    fn can_load_ecdsa_nistp521_pkcs8() {
        let key = PrivatePkcs8KeyDer::from(&include_bytes!("testdata/nistp521key.pkcs8.der")[..]);
        assert!(any_eddsa_type(&key).is_err());
        let key = PrivateKeyDer::Pkcs8(key);
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_ok());
    }

    #[test]
    fn can_load_ecdsa_nistp521_sec1() {
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            &include_bytes!("testdata/nistp521key.der")[..],
        ));
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_ok());
    }

    #[test]
    fn can_sign_ecdsa_nistp521() {
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            &include_bytes!("testdata/nistp521key.der")[..],
        ));

        let k = any_supported_type(&key).unwrap();
        assert_eq!(format!("{k:?}"), "EcdsaSigningKey { algorithm: ECDSA, .. }");
        assert_eq!(k.algorithm(), SignatureAlgorithm::ECDSA);

        assert!(
            k.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
                .is_none()
        );
        assert!(
            k.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        assert!(
            k.choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
                .is_none()
        );
        let s = k
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP521_SHA512])
            .unwrap();
        assert_eq!(
            format!("{s:?}"),
            "EcdsaSigner { scheme: ECDSA_NISTP521_SHA512, .. }"
        );
        assert_eq!(s.scheme(), SignatureScheme::ECDSA_NISTP521_SHA512);
        // nb. signature is variable length and asn.1-encoded
        assert!(s.sign(b"hello").unwrap().starts_with(&[0x30]));
    }

    #[test]
    fn can_load_eddsa_pkcs8() {
        let key = PrivatePkcs8KeyDer::from(&include_bytes!("testdata/eddsakey.der")[..]);
        assert!(any_eddsa_type(&key).is_ok());
        let key = PrivateKeyDer::Pkcs8(key);
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_err());
    }

    #[test]
    fn can_sign_eddsa() {
        let key = PrivatePkcs8KeyDer::from(&include_bytes!("testdata/eddsakey.der")[..]);

        let k = any_eddsa_type(&key).unwrap();
        assert_eq!(
            format!("{k:?}"),
            "Ed25519SigningKey { algorithm: ED25519, .. }"
        );
        assert_eq!(k.algorithm(), SignatureAlgorithm::ED25519);

        assert!(
            k.choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
                .is_none()
        );
        assert!(
            k.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        let s = k.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
        assert_eq!(format!("{s:?}"), "Ed25519Signer { scheme: ED25519, .. }");
        assert_eq!(s.scheme(), SignatureScheme::ED25519);
        assert_eq!(s.sign(b"hello").unwrap().len(), 64);
    }

    #[test]
    fn can_load_rsa2048_pkcs8() {
        let key = PrivatePkcs8KeyDer::from(&include_bytes!("testdata/rsa2048key.pkcs8.der")[..]);
        assert!(any_eddsa_type(&key).is_err());
        let key = PrivateKeyDer::Pkcs8(key);
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_err());
    }

    #[test]
    fn can_load_rsa2048_pkcs1() {
        let key = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
            &include_bytes!("testdata/rsa2048key.pkcs1.der")[..],
        ));
        assert!(any_supported_type(&key).is_ok());
        assert!(any_ecdsa_type(&key).is_err());
    }

    #[test]
    fn can_sign_rsa2048() {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            &include_bytes!("testdata/rsa2048key.pkcs8.der")[..],
        ));

        let k = any_supported_type(&key).unwrap();
        assert_eq!(format!("{k:?}"), "RsaSigningKey { algorithm: RSA, .. }");
        assert_eq!(k.algorithm(), SignatureAlgorithm::RSA);

        assert!(
            k.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        assert!(k.choose_scheme(&[SignatureScheme::ED25519]).is_none());

        let s = k.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256]).unwrap();
        assert_eq!(format!("{s:?}"), "RsaSigner { scheme: RSA_PSS_SHA256, .. }");
        assert_eq!(s.scheme(), SignatureScheme::RSA_PSS_SHA256);
        assert_eq!(s.sign(b"hello").unwrap().len(), 256);

        for scheme in &[
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ] {
            k.choose_scheme(&[*scheme]).unwrap();
        }
    }

    #[test]
    fn cannot_load_invalid_pkcs8_encoding() {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(&b"invalid"[..]));
        assert_eq!(
            any_supported_type(&key).err(),
            Some(Error::General(
                "failed to parse private key as RSA, ECDSA, or EdDSA".into()
            ))
        );
        assert_eq!(
            any_ecdsa_type(&key).err(),
            Some(Error::General(
                "failed to parse ECDSA private key as PKCS#8 or SEC1".into()
            ))
        );
        assert_eq!(
            RsaSigningKey::new(&key).err(),
            Some(Error::General(
                "failed to parse RSA private key: PKCS#8 ASN.1 error: unexpected ASN.1 DER tag: expected SEQUENCE, got APPLICATION [9] (constructed)".into()
            ))
        );
    }

    #[cfg(all(feature = "std", feature = "ml-dsa"))]
    #[test]
    fn ml_dsa() {
        use alloc::vec;

        use rcgen::{
            CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        use rustls::{
            ClientConfig, ClientConnection, ConnectionCommon, RootCertStore, ServerConfig,
            ServerConnection, SideData,
        };

        fn transfer<L: SideData, R: SideData>(
            from: &mut ConnectionCommon<L>,
            to: &mut ConnectionCommon<R>,
        ) {
            let mut tls = Vec::new();
            while from.wants_write() {
                from.write_tls(&mut tls).unwrap();
            }
            let mut pending = tls.as_slice();
            while !pending.is_empty() {
                to.read_tls(&mut pending).unwrap();
                to.process_new_packets().unwrap();
            }
        }

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44).unwrap();
        let mut ca_params = CertificateParams::new(vec!["Test CA".into()]).unwrap();
        ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ];
        ca_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

        let ee_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap();
        let ee_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let ee_cert = ee_params.signed_by(&ee_key, &issuer).unwrap();

        let provider = Arc::new(crate::default_provider());
        let server_config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![ee_cert.der().clone()],
                PrivateKeyDer::try_from(ee_key.serialize_der()).unwrap(),
            )
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let client_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let name = "localhost".try_into().unwrap();
        let mut client = ClientConnection::new(Arc::new(client_config), name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
        for _ in 0..3 {
            transfer(&mut client, &mut server);
            transfer(&mut server, &mut client);
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
    }
}
