use core::fmt::Debug;
use core::marker::PhantomData;

use der::Decode;
use digest::Digest;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{pkcs1v15, pss};
use sha2::{Sha256, Sha384, Sha512};
use signature::Verifier;
use signature::hazmat::PrehashVerifier;

/// A signature verification algorithm, as `aws_lc_rs::signature::VerificationAlgorithm`.
pub(crate) trait VerificationAlgorithm: Debug + Sync + Send {
    /// Verify the signature `signature` of message `msg` with the public key `public_key`.
    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), ()>;
}

/// The length of the largest field element, of P-521.
const FIELD_BYTES: usize = 66;

/// ECDSA with an ASN.1 signature, for a curve and a digest of the RustCrypto crates.
pub(crate) struct EcdsaVerificationAlgorithm<K, S, D> {
    /// The length of a field element of the curve.
    field_bytes: usize,
    parameters: PhantomData<fn() -> (K, S, D)>,
}

impl<K, S, D> Debug for EcdsaVerificationAlgorithm<K, S, D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcdsaVerificationAlgorithm")
            .field("field_bytes", &self.field_bytes)
            .finish()
    }
}

macro_rules! ecdsa {
    ($name:ident, $curve:ident, $digest:ty, $field_bytes:expr) => {
        impl VerificationAlgorithm
            for EcdsaVerificationAlgorithm<
                $curve::ecdsa::VerifyingKey,
                $curve::ecdsa::DerSignature,
                $digest,
            >
        {
            fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), ()> {
                let signature = $curve::ecdsa::DerSignature::from_der(signature).map_err(|_| ())?;
                let verifying_key =
                    $curve::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| ())?;
                let digest = <$digest>::digest(msg);
                // SEC 1, section 4.1.4: a digest shorter than the order counts as a number,
                // so it is extended with zeros in front. `verify_prehash` refuses one below
                // half the length, as SHA-256 is for P-521.
                let mut prehash = [0; FIELD_BYTES];
                let field = prehash.len().min(self.field_bytes);
                let tail = prehash
                    .get_mut(..field)
                    .and_then(|bytes| bytes.get_mut(field.saturating_sub(digest.len())..));
                let prehash = match tail {
                    Some(tail) if digest.len() < field => {
                        tail.copy_from_slice(&digest);
                        prehash.get(..field).unwrap_or_default()
                    }
                    _ => digest.as_slice(),
                };
                verifying_key
                    .verify_prehash(prehash, &signature)
                    .map_err(|_| ())
            }
        }

        #[allow(clippy::type_complexity)]
        pub(crate) static $name: EcdsaVerificationAlgorithm<
            $curve::ecdsa::VerifyingKey,
            $curve::ecdsa::DerSignature,
            $digest,
        > = EcdsaVerificationAlgorithm {
            field_bytes: $field_bytes,
            parameters: PhantomData,
        };
    };
}

ecdsa!(ECDSA_P256_SHA256_ASN1, p256, Sha256, 32);
ecdsa!(ECDSA_P256_SHA384_ASN1, p256, Sha384, 32);
ecdsa!(ECDSA_P256_SHA512_ASN1, p256, Sha512, 32);
ecdsa!(ECDSA_P384_SHA256_ASN1, p384, Sha256, 48);
ecdsa!(ECDSA_P384_SHA384_ASN1, p384, Sha384, 48);
ecdsa!(ECDSA_P384_SHA512_ASN1, p384, Sha512, 48);
ecdsa!(ECDSA_P521_SHA256_ASN1, p521, Sha256, 66);
ecdsa!(ECDSA_P521_SHA384_ASN1, p521, Sha384, 66);
ecdsa!(ECDSA_P521_SHA512_ASN1, p521, Sha512, 66);

/// The smallest RSA modulus the algorithms named `2048_8192` accept, also for signing keys.
pub(crate) const RSA_MIN_MODULUS_BITS: u32 = 2048;

/// RSA with a padding and a digest of the RustCrypto crates, for a range of modulus sizes.
pub(crate) struct RsaParameters<V> {
    min_bits: u32,
    max_bits: u32,
    parameters: PhantomData<fn() -> V>,
}

impl<V> Debug for RsaParameters<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaParameters")
            .field("min_bits", &self.min_bits)
            .field("max_bits", &self.max_bits)
            .finish()
    }
}

macro_rules! rsa {
    ($name:ident, $verifying_key:ty, $signature:ty, $min_bits:ty) => {
        impl VerificationAlgorithm for RsaParameters<($verifying_key, $min_bits)> {
            fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), ()> {
                let public_key = rsa::PublicKey::from_pkcs1_der(public_key).map_err(|_| ())?;
                let bits = public_key.n().bit_width();
                if bits < self.min_bits || bits > self.max_bits {
                    return Err(());
                }
                let signature = <$signature>::try_from(signature).map_err(|_| ())?;
                <$verifying_key>::new(public_key)
                    .verify(msg, &signature)
                    .map_err(|_| ())
            }
        }

        pub(crate) static $name: RsaParameters<($verifying_key, $min_bits)> = RsaParameters {
            min_bits: <$min_bits>::BITS,
            max_bits: 8192,
            parameters: PhantomData,
        };
    };
}

/// A minimum modulus size as a type, so that one padding and digest has an algorithm per size.
pub(crate) trait MinBits {
    const BITS: u32;
}

#[derive(Debug)]
pub(crate) struct Min2048;
#[derive(Debug)]
pub(crate) struct Min3072;

impl MinBits for Min2048 {
    const BITS: u32 = RSA_MIN_MODULUS_BITS;
}

impl MinBits for Min3072 {
    const BITS: u32 = 3072;
}

rsa!(
    RSA_PKCS1_2048_8192_SHA256,
    pkcs1v15::VerifyingKey<Sha256>,
    pkcs1v15::Signature,
    Min2048
);
rsa!(
    RSA_PKCS1_2048_8192_SHA384,
    pkcs1v15::VerifyingKey<Sha384>,
    pkcs1v15::Signature,
    Min2048
);
rsa!(
    RSA_PKCS1_2048_8192_SHA512,
    pkcs1v15::VerifyingKey<Sha512>,
    pkcs1v15::Signature,
    Min2048
);
rsa!(
    RSA_PKCS1_3072_8192_SHA384,
    pkcs1v15::VerifyingKey<Sha384>,
    pkcs1v15::Signature,
    Min3072
);
rsa!(
    RSA_PSS_2048_8192_SHA256,
    pss::VerifyingKey<Sha256>,
    pss::Signature,
    Min2048
);
rsa!(
    RSA_PSS_2048_8192_SHA384,
    pss::VerifyingKey<Sha384>,
    pss::Signature,
    Min2048
);
rsa!(
    RSA_PSS_2048_8192_SHA512,
    pss::VerifyingKey<Sha512>,
    pss::Signature,
    Min2048
);

#[derive(Debug)]
pub(crate) struct EdDSAParameters;

impl VerificationAlgorithm for EdDSAParameters {
    fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), ()> {
        let public_key = public_key.try_into().map_err(|_| ())?;
        let signature = ed25519_dalek::Signature::from_slice(signature).map_err(|_| ())?;
        ed25519_dalek::VerifyingKey::from_bytes(public_key)
            .map_err(|_| ())?
            .verify(msg, &signature)
            .map_err(|_| ())
    }
}

pub(crate) static ED25519: EdDSAParameters = EdDSAParameters;

#[cfg(feature = "ml-dsa")]
pub(crate) use self::pqdsa::{ML_DSA_44, ML_DSA_65, ML_DSA_87, MLDSA65_ED25519_SHA512};

#[cfg(feature = "ml-dsa")]
mod pqdsa {
    use core::fmt::Debug;
    use core::marker::PhantomData;

    use ml_dsa::{
        EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
    };
    use signature::Verifier;

    use super::VerificationAlgorithm;
    use crate::composite::{
        LABEL, ML_DSA_PUBLIC_KEY_LEN, ML_DSA_SIGNATURE_LEN, message_representative,
    };

    pub(crate) struct PqdsaVerificationAlgorithm<P>(PhantomData<fn() -> P>);

    impl<P> Debug for PqdsaVerificationAlgorithm<P> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("PqdsaVerificationAlgorithm").finish()
        }
    }

    impl<P: MlDsaParams> VerificationAlgorithm for PqdsaVerificationAlgorithm<P> {
        fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), ()> {
            let public_key = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| ())?;
            let signature = Signature::<P>::try_from(signature).map_err(|_| ())?;
            // draft-ietf-tls-mldsa requires pure ML-DSA with an empty context.
            VerifyingKey::<P>::decode(&public_key)
                .verify_with_context(msg, &[], &signature)
                .then_some(())
                .ok_or(())
        }
    }

    pub(crate) static ML_DSA_44: PqdsaVerificationAlgorithm<MlDsa44> =
        PqdsaVerificationAlgorithm(PhantomData);
    pub(crate) static ML_DSA_65: PqdsaVerificationAlgorithm<MlDsa65> =
        PqdsaVerificationAlgorithm(PhantomData);
    pub(crate) static ML_DSA_87: PqdsaVerificationAlgorithm<MlDsa87> =
        PqdsaVerificationAlgorithm(PhantomData);

    #[derive(Debug)]
    pub(crate) struct CompositeVerificationAlgorithm;

    impl VerificationAlgorithm for CompositeVerificationAlgorithm {
        fn verify(&self, public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), ()> {
            let (ml_dsa_key, ed25519_key) = public_key
                .split_at_checked(ML_DSA_PUBLIC_KEY_LEN)
                .ok_or(())?;
            let (ml_dsa_signature, ed25519_signature) =
                signature.split_at_checked(ML_DSA_SIGNATURE_LEN).ok_or(())?;

            let ml_dsa_key =
                EncodedVerifyingKey::<MlDsa65>::try_from(ml_dsa_key).map_err(|_| ())?;
            let ml_dsa_signature =
                Signature::<MlDsa65>::try_from(ml_dsa_signature).map_err(|_| ())?;
            let ed25519_key = ed25519_key.try_into().map_err(|_| ())?;
            let ed25519_key =
                ed25519_dalek::VerifyingKey::from_bytes(ed25519_key).map_err(|_| ())?;
            let ed25519_signature =
                ed25519_dalek::Signature::from_slice(ed25519_signature).map_err(|_| ())?;

            let representative = message_representative(msg);
            let is_ml_dsa_valid = VerifyingKey::<MlDsa65>::decode(&ml_dsa_key).verify_with_context(
                &representative,
                LABEL,
                &ml_dsa_signature,
            );
            let is_ed25519_valid = ed25519_key
                .verify(&representative, &ed25519_signature)
                .is_ok();

            // RFC 10073, Section 3.3: the composite is valid only if both components are.
            (is_ml_dsa_valid & is_ed25519_valid).then_some(()).ok_or(())
        }
    }

    pub(crate) static MLDSA65_ED25519_SHA512: CompositeVerificationAlgorithm =
        CompositeVerificationAlgorithm;
}
