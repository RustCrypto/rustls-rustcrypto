use der::Decode;
use digest::{Digest, FixedOutputReset};
#[cfg(feature = "ml-dsa")]
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pkcs8::AssociatedOid;
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{pkcs1v15, pss};
use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;
use sha2::{Sha256, Sha384, Sha512};
use signature::Verifier;
use signature::hazmat::PrehashVerifier;

#[cfg(feature = "ml-dsa")]
use crate::composite::{
    LABEL, ML_DSA_PUBLIC_KEY_LEN, ML_DSA_SIGNATURE_LEN, message_representative,
};

/// A `WebPkiSupportedAlgorithms` value that reflects webpki's capabilities when
/// compiled against rustcrypto.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ECDSA_P256_SHA256,
        ECDSA_P256_SHA384,
        ECDSA_P256_SHA512,
        ECDSA_P384_SHA256,
        ECDSA_P384_SHA384,
        ECDSA_P384_SHA512,
        ECDSA_P521_SHA256,
        ECDSA_P521_SHA384,
        ECDSA_P521_SHA512,
        ED25519,
        RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        RSA_PKCS1_2048_8192_SHA256,
        RSA_PKCS1_2048_8192_SHA384,
        RSA_PKCS1_2048_8192_SHA512,
        RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        #[cfg(feature = "ml-dsa")]
        ML_DSA_44,
        #[cfg(feature = "ml-dsa")]
        ML_DSA_65,
        #[cfg(feature = "ml-dsa")]
        ML_DSA_87,
        #[cfg(feature = "ml-dsa")]
        MLDSA65_ED25519_SHA512,
    ],
    mapping: &[
        // Note: for TLS1.2 the curve is not fixed by SignatureScheme. For TLS1.3 it is.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[ECDSA_P384_SHA384, ECDSA_P256_SHA384, ECDSA_P521_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[ECDSA_P256_SHA256, ECDSA_P384_SHA256, ECDSA_P521_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[ECDSA_P521_SHA512, ECDSA_P384_SHA512, ECDSA_P256_SHA512],
        ),
        (SignatureScheme::ED25519, &[ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[RSA_PKCS1_2048_8192_SHA256],
        ),
        #[cfg(feature = "ml-dsa")]
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        #[cfg(feature = "ml-dsa")]
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        #[cfg(feature = "ml-dsa")]
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
        #[cfg(feature = "ml-dsa")]
        (
            crate::composite::MLDSA65_ED25519_SHA512,
            &[MLDSA65_ED25519_SHA512],
        ),
    ],
};

/// An array of all the verification algorithms exported by this crate.
pub static ALL_VERIFICATION_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    ECDSA_P256_SHA256,
    ECDSA_P256_SHA384,
    ECDSA_P256_SHA512,
    ECDSA_P384_SHA256,
    ECDSA_P384_SHA384,
    ECDSA_P384_SHA512,
    ECDSA_P521_SHA256,
    ECDSA_P521_SHA384,
    ECDSA_P521_SHA512,
    ED25519,
    RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    RSA_PKCS1_3072_8192_SHA384,
    RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    #[cfg(feature = "ml-dsa")]
    ML_DSA_44,
    #[cfg(feature = "ml-dsa")]
    ML_DSA_65,
    #[cfg(feature = "ml-dsa")]
    ML_DSA_87,
    #[cfg(feature = "ml-dsa")]
    MLDSA65_ED25519_SHA512,
];

/// Verifies `signature` over `message` with `public_key`.
type VerificationAlgorithm =
    fn(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature>;

/// A `SignatureVerificationAlgorithm` implemented using the RustCrypto crates.
#[derive(Debug)]
struct RustCryptoVerificationAlgorithm {
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
    verification_alg: VerificationAlgorithm,
}

impl SignatureVerificationAlgorithm for RustCryptoVerificationAlgorithm {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        if matches!(
            self.public_key_alg_id,
            alg_id::ECDSA_P256 | alg_id::ECDSA_P384 | alg_id::ECDSA_P521
        ) {
            // Restrict the allowed encodings of EC public keys.
            //
            // "The first octet of the OCTET STRING indicates whether the key is
            //  compressed or uncompressed.  The uncompressed form is indicated
            //  by 0x04 and the compressed form is indicated by either 0x02 or
            //  0x03 (see 2.3.3 in [SEC1]).  The public key MUST be rejected if
            //  any other value is included in the first octet."
            // -- <https://www.rfc-editor.org/info/rfc5480#section-2.2>
            match public_key.first() {
                Some(0x04) | Some(0x02) | Some(0x03) => {}
                _ => return Err(InvalidSignature),
            };
        }
        (self.verification_alg)(public_key, message, signature)
    }

    fn fips(&self) -> bool {
        crate::fips()
    }
}

/// ECDSA signatures using the P-256 curve and SHA-256.
pub static ECDSA_P256_SHA256: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P256,
        signature_alg_id: alg_id::ECDSA_SHA256,
        verification_alg: ecdsa_p256::<Sha256>,
    };

/// ECDSA signatures using the P-256 curve and SHA-384. Deprecated.
pub static ECDSA_P256_SHA384: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P256,
        signature_alg_id: alg_id::ECDSA_SHA384,
        verification_alg: ecdsa_p256::<Sha384>,
    };

/// ECDSA signatures using the P-256 curve and SHA-512. Deprecated.
pub static ECDSA_P256_SHA512: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P256,
        signature_alg_id: alg_id::ECDSA_SHA512,
        verification_alg: ecdsa_p256::<Sha512>,
    };

/// ECDSA signatures using the P-384 curve and SHA-256. Deprecated.
pub static ECDSA_P384_SHA256: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P384,
        signature_alg_id: alg_id::ECDSA_SHA256,
        verification_alg: ecdsa_p384::<Sha256>,
    };

/// ECDSA signatures using the P-384 curve and SHA-384.
pub static ECDSA_P384_SHA384: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P384,
        signature_alg_id: alg_id::ECDSA_SHA384,
        verification_alg: ecdsa_p384::<Sha384>,
    };

/// ECDSA signatures using the P-384 curve and SHA-512. Deprecated.
pub static ECDSA_P384_SHA512: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P384,
        signature_alg_id: alg_id::ECDSA_SHA512,
        verification_alg: ecdsa_p384::<Sha512>,
    };

/// ECDSA signatures using the P-521 curve and SHA-256.
pub static ECDSA_P521_SHA256: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P521,
        signature_alg_id: alg_id::ECDSA_SHA256,
        verification_alg: ecdsa_p521::<Sha256>,
    };

/// ECDSA signatures using the P-521 curve and SHA-384.
pub static ECDSA_P521_SHA384: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P521,
        signature_alg_id: alg_id::ECDSA_SHA384,
        verification_alg: ecdsa_p521::<Sha384>,
    };

/// ECDSA signatures using the P-521 curve and SHA-512.
pub static ECDSA_P521_SHA512: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P521,
        signature_alg_id: alg_id::ECDSA_SHA512,
        verification_alg: ecdsa_p521::<Sha512>,
    };

/// RSA PKCS#1 1.5 signatures using SHA-256 for keys of 2048-8192 bits.
pub static RSA_PKCS1_2048_8192_SHA256: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA256,
        verification_alg: rsa_pkcs1::<Sha256, 2048>,
    };

/// RSA PKCS#1 1.5 signatures using SHA-384 for keys of 2048-8192 bits.
pub static RSA_PKCS1_2048_8192_SHA384: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA384,
        verification_alg: rsa_pkcs1::<Sha384, 2048>,
    };

/// RSA PKCS#1 1.5 signatures using SHA-512 for keys of 2048-8192 bits.
pub static RSA_PKCS1_2048_8192_SHA512: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA512,
        verification_alg: rsa_pkcs1::<Sha512, 2048>,
    };

/// ML-DSA signatures using the [4, 4] matrix (security strength category 2).
#[cfg(feature = "ml-dsa")]
pub static ML_DSA_44: &dyn SignatureVerificationAlgorithm = &RustCryptoVerificationAlgorithm {
    public_key_alg_id: alg_id::ML_DSA_44,
    signature_alg_id: alg_id::ML_DSA_44,
    verification_alg: ml_dsa::<MlDsa44>,
};

/// ML-DSA signatures using the [6, 5] matrix (security strength category 3).
#[cfg(feature = "ml-dsa")]
pub static ML_DSA_65: &dyn SignatureVerificationAlgorithm = &RustCryptoVerificationAlgorithm {
    public_key_alg_id: alg_id::ML_DSA_65,
    signature_alg_id: alg_id::ML_DSA_65,
    verification_alg: ml_dsa::<MlDsa65>,
};

/// ML-DSA signatures using the [8. 7] matrix (security strength category 5).
#[cfg(feature = "ml-dsa")]
pub static ML_DSA_87: &dyn SignatureVerificationAlgorithm = &RustCryptoVerificationAlgorithm {
    public_key_alg_id: alg_id::ML_DSA_87,
    signature_alg_id: alg_id::ML_DSA_87,
    verification_alg: ml_dsa::<MlDsa87>,
};

/// RSA PKCS#1 1.5 signatures using SHA-256 for keys of 2048-8192 bits,
/// with illegally absent AlgorithmIdentifier parameters.
///
/// RFC4055 says on sha256WithRSAEncryption and company:
///
/// >   When any of these four object identifiers appears within an
/// >   AlgorithmIdentifier, the parameters MUST be NULL.  Implementations
/// >   MUST accept the parameters being absent as well as present.
///
/// This algorithm covers the absent case, [`RSA_PKCS1_2048_8192_SHA256`] covers
/// the present case.
pub static RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: AlgorithmIdentifier::from_slice(include_bytes!(
            "data/alg-rsa-pkcs1-sha256-absent-params.der"
        )),
        verification_alg: rsa_pkcs1::<Sha256, 2048>,
    };

/// RSA PKCS#1 1.5 signatures using SHA-384 for keys of 2048-8192 bits,
/// with illegally absent AlgorithmIdentifier parameters.
///
/// RFC4055 says on sha256WithRSAEncryption and company:
///
/// >   When any of these four object identifiers appears within an
/// >   AlgorithmIdentifier, the parameters MUST be NULL.  Implementations
/// >   MUST accept the parameters being absent as well as present.
///
/// This algorithm covers the absent case, [`RSA_PKCS1_2048_8192_SHA384`] covers
/// the present case.
pub static RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: AlgorithmIdentifier::from_slice(include_bytes!(
            "data/alg-rsa-pkcs1-sha384-absent-params.der"
        )),
        verification_alg: rsa_pkcs1::<Sha384, 2048>,
    };

/// RSA PKCS#1 1.5 signatures using SHA-512 for keys of 2048-8192 bits,
/// with illegally absent AlgorithmIdentifier parameters.
///
/// RFC4055 says on sha256WithRSAEncryption and company:
///
/// >   When any of these four object identifiers appears within an
/// >   AlgorithmIdentifier, the parameters MUST be NULL.  Implementations
/// >   MUST accept the parameters being absent as well as present.
///
/// This algorithm covers the absent case, [`RSA_PKCS1_2048_8192_SHA512`] covers
/// the present case.
pub static RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: AlgorithmIdentifier::from_slice(include_bytes!(
            "data/alg-rsa-pkcs1-sha512-absent-params.der"
        )),
        verification_alg: rsa_pkcs1::<Sha512, 2048>,
    };

/// RSA PKCS#1 1.5 signatures using SHA-384 for keys of 3072-8192 bits.
pub static RSA_PKCS1_3072_8192_SHA384: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA384,
        verification_alg: rsa_pkcs1::<Sha384, 3072>,
    };

/// RSA PSS signatures using SHA-256 for keys of 2048-8192 bits and of
/// type rsaEncryption; see [RFC 4055 Section 1.2].
///
/// [RFC 4055 Section 1.2]: https://tools.ietf.org/html/rfc4055#section-1.2
pub static RSA_PSS_2048_8192_SHA256_LEGACY_KEY: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PSS_SHA256,
        verification_alg: rsa_pss::<Sha256>,
    };

/// RSA PSS signatures using SHA-384 for keys of 2048-8192 bits and of
/// type rsaEncryption; see [RFC 4055 Section 1.2].
///
/// [RFC 4055 Section 1.2]: https://tools.ietf.org/html/rfc4055#section-1.2
pub static RSA_PSS_2048_8192_SHA384_LEGACY_KEY: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PSS_SHA384,
        verification_alg: rsa_pss::<Sha384>,
    };

/// RSA PSS signatures using SHA-512 for keys of 2048-8192 bits and of
/// type rsaEncryption; see [RFC 4055 Section 1.2].
///
/// [RFC 4055 Section 1.2]: https://tools.ietf.org/html/rfc4055#section-1.2
pub static RSA_PSS_2048_8192_SHA512_LEGACY_KEY: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PSS_SHA512,
        verification_alg: rsa_pss::<Sha512>,
    };

/// ED25519 signatures according to RFC 8410
pub static ED25519: &dyn SignatureVerificationAlgorithm = &RustCryptoVerificationAlgorithm {
    public_key_alg_id: alg_id::ED25519,
    signature_alg_id: alg_id::ED25519,
    verification_alg: ed25519,
};

/// The composite `id-MLDSA65-Ed25519-SHA512` of RFC 10073, which rustls-webpki does not have.
#[cfg(feature = "ml-dsa")]
pub static MLDSA65_ED25519_SHA512: &dyn SignatureVerificationAlgorithm =
    &RustCryptoVerificationAlgorithm {
        public_key_alg_id: crate::composite::ALG_ID,
        signature_alg_id: crate::composite::ALG_ID,
        verification_alg: mldsa65_ed25519_sha512,
    };

/// The smallest RSA modulus the algorithms named `2048_8192` accept, also for signing keys.
pub(crate) const RSA_MIN_MODULUS_BITS: u32 = 2048;

/// The largest RSA modulus accepted, also for signing keys.
pub(crate) const RSA_MAX_MODULUS_BITS: u32 = 8192;

// The RustCrypto crates have a type per curve and digest, where aws-lc-rs has one
// `signature::VerificationAlgorithm` value for each combination.
macro_rules! ecdsa {
    ($name:ident, $curve:ident) => {
        fn $name<D: Digest>(
            public_key: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), InvalidSignature> {
            let signature =
                $curve::ecdsa::DerSignature::from_der(signature).map_err(|_| InvalidSignature)?;
            let verifying_key = $curve::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|_| InvalidSignature)?;
            let digest = D::digest(message);
            // SEC 1, section 4.1.4: a digest shorter than the order counts as a number,
            // so it is extended with zeros in front. `verify_prehash` refuses one below
            // half the length, as SHA-256 is for P-521.
            let mut prehash = $curve::FieldBytes::default();
            let field = prehash.len();
            let prehash = match prehash.get_mut(field.saturating_sub(digest.len())..) {
                Some(tail) if digest.len() < field => {
                    tail.copy_from_slice(&digest);
                    prehash.as_slice()
                }
                _ => digest.as_slice(),
            };
            verifying_key
                .verify_prehash(prehash, &signature)
                .map_err(|_| InvalidSignature)
        }
    };
}

ecdsa!(ecdsa_p256, p256);
ecdsa!(ecdsa_p384, p384);
ecdsa!(ecdsa_p521, p521);

fn rsa_public_key(public_key: &[u8], min_bits: u32) -> Result<rsa::PublicKey, InvalidSignature> {
    let public_key = rsa::PublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
    let bits = public_key.n().bit_width();
    if bits < min_bits || bits > RSA_MAX_MODULUS_BITS {
        return Err(InvalidSignature);
    }
    Ok(public_key)
}

fn rsa_pkcs1<D, const MIN_BITS: u32>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature>
where
    D: Digest + AssociatedOid,
{
    let public_key = rsa_public_key(public_key, MIN_BITS)?;
    let signature = pkcs1v15::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
    pkcs1v15::VerifyingKey::<D>::new(public_key)
        .verify(message, &signature)
        .map_err(|_| InvalidSignature)
}

fn rsa_pss<D>(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature>
where
    D: Digest + FixedOutputReset,
{
    let public_key = rsa_public_key(public_key, RSA_MIN_MODULUS_BITS)?;
    let signature = pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
    pss::VerifyingKey::<D>::new(public_key)
        .verify(message, &signature)
        .map_err(|_| InvalidSignature)
}

fn ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
    let public_key = public_key.try_into().map_err(|_| InvalidSignature)?;
    let signature =
        ed25519_dalek::Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
    ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .map_err(|_| InvalidSignature)?
        .verify(message, &signature)
        .map_err(|_| InvalidSignature)
}

#[cfg(feature = "ml-dsa")]
fn ml_dsa<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let public_key =
        EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| InvalidSignature)?;
    let signature = ml_dsa::Signature::<P>::try_from(signature).map_err(|_| InvalidSignature)?;
    // draft-ietf-tls-mldsa requires pure ML-DSA with an empty context.
    ml_dsa::VerifyingKey::<P>::decode(&public_key)
        .verify_with_context(message, &[], &signature)
        .then_some(())
        .ok_or(InvalidSignature)
}

#[cfg(feature = "ml-dsa")]
fn mldsa65_ed25519_sha512(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let (ml_dsa_key, ed25519_key) = public_key
        .split_at_checked(ML_DSA_PUBLIC_KEY_LEN)
        .ok_or(InvalidSignature)?;
    let (ml_dsa_signature, ed25519_signature) = signature
        .split_at_checked(ML_DSA_SIGNATURE_LEN)
        .ok_or(InvalidSignature)?;

    let ml_dsa_key =
        EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_key).map_err(|_| InvalidSignature)?;
    let ml_dsa_signature =
        ml_dsa::Signature::<MlDsa65>::try_from(ml_dsa_signature).map_err(|_| InvalidSignature)?;
    let ed25519_key = ed25519_key.try_into().map_err(|_| InvalidSignature)?;
    let ed25519_key =
        ed25519_dalek::VerifyingKey::from_bytes(ed25519_key).map_err(|_| InvalidSignature)?;
    let ed25519_signature =
        ed25519_dalek::Signature::from_slice(ed25519_signature).map_err(|_| InvalidSignature)?;

    let representative = message_representative(message);
    let is_ml_dsa_valid = ml_dsa::VerifyingKey::<MlDsa65>::decode(&ml_dsa_key).verify_with_context(
        &representative,
        LABEL,
        &ml_dsa_signature,
    );
    let is_ed25519_valid = ed25519_key
        .verify(&representative, &ed25519_signature)
        .is_ok();

    // RFC 10073, Section 3.3: the composite is valid only if both components are.
    (is_ml_dsa_valid & is_ed25519_valid)
        .then_some(())
        .ok_or(InvalidSignature)
}
