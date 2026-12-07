use paste::paste;
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{PublicKey, pkcs1v15, pss};
use sha2::{Sha256, Sha384, Sha512};
use signature::Verifier;

/// The smallest modulus accepted, as in aws-lc-rs and ring. The `rsa` crate bounds it above.
pub(crate) const MIN_MODULUS_BITS: u32 = 2048;

macro_rules! impl_generic_rsa_verifer {
    (
        $name:ident,
        $public_key_algo:expr,
        $signature_alg_id:expr,
        $verifying_key:ty,
        $signature:ty
    ) => {
        paste! {
            #[allow(non_camel_case_types)]
            #[derive(Debug)]
            struct [<RsaVerifier_ $name>];

            impl SignatureVerificationAlgorithm for [<RsaVerifier_ $name>] {
                fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                    $public_key_algo
                }

                fn signature_alg_id(&self) -> AlgorithmIdentifier {
                    $signature_alg_id
                }

                fn verify_signature(
                    &self,
                    public_key: &[u8],
                    message: &[u8],
                    signature: &[u8],
                ) -> Result<(), InvalidSignature> {
                        let public_key = PublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
                        if public_key.n().bit_width() < MIN_MODULUS_BITS {
                            return Err(InvalidSignature);
                        }
                        let signature = <$signature>::try_from(signature).map_err(|_| InvalidSignature)?;
                        <$verifying_key>::new(public_key)
                            .verify(message, &signature)
                            .map_err(|_| InvalidSignature)
                }
            }

            pub const $name: &dyn SignatureVerificationAlgorithm = &[<RsaVerifier_ $name>];
        }
    };
}

impl_generic_rsa_verifer!(
    RSA_PKCS1_SHA256,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA256,
    pkcs1v15::VerifyingKey<Sha256>,
    pkcs1v15::Signature
);
impl_generic_rsa_verifer!(
    RSA_PKCS1_SHA384,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA384,
    pkcs1v15::VerifyingKey<Sha384>,
    pkcs1v15::Signature
);
impl_generic_rsa_verifer!(
    RSA_PKCS1_SHA512,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA512,
    pkcs1v15::VerifyingKey<Sha512>,
    pkcs1v15::Signature
);

impl_generic_rsa_verifer!(
    RSA_PSS_SHA256,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA256,
    pss::VerifyingKey<Sha256>,
    pss::Signature
);
impl_generic_rsa_verifer!(
    RSA_PSS_SHA384,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA384,
    pss::VerifyingKey<Sha384>,
    pss::Signature
);
impl_generic_rsa_verifer!(
    RSA_PSS_SHA512,
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA512,
    pss::VerifyingKey<Sha512>,
    pss::Signature
);

/// `sha256WithRSAEncryption`, `sha384WithRSAEncryption` and `sha512WithRSAEncryption` without
/// the NULL parameters RFC 4055 asks for. Some certificates leave them out.
const RSA_PKCS1_SHA256_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);
const RSA_PKCS1_SHA384_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);
const RSA_PKCS1_SHA512_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

impl_generic_rsa_verifer!(
    RSA_PKCS1_SHA256_ABSENT_PARAMS,
    alg_id::RSA_ENCRYPTION,
    RSA_PKCS1_SHA256_ABSENT_PARAMS_ID,
    pkcs1v15::VerifyingKey<Sha256>,
    pkcs1v15::Signature
);
impl_generic_rsa_verifer!(
    RSA_PKCS1_SHA384_ABSENT_PARAMS,
    alg_id::RSA_ENCRYPTION,
    RSA_PKCS1_SHA384_ABSENT_PARAMS_ID,
    pkcs1v15::VerifyingKey<Sha384>,
    pkcs1v15::Signature
);
impl_generic_rsa_verifer!(
    RSA_PKCS1_SHA512_ABSENT_PARAMS,
    alg_id::RSA_ENCRYPTION,
    RSA_PKCS1_SHA512_ABSENT_PARAMS_ID,
    pkcs1v15::VerifyingKey<Sha512>,
    pkcs1v15::Signature
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_params_identifiers_are_the_usual_ones_without_the_null() {
        let pairs = [
            (RSA_PKCS1_SHA256_ABSENT_PARAMS_ID, alg_id::RSA_PKCS1_SHA256),
            (RSA_PKCS1_SHA384_ABSENT_PARAMS_ID, alg_id::RSA_PKCS1_SHA384),
            (RSA_PKCS1_SHA512_ABSENT_PARAMS_ID, alg_id::RSA_PKCS1_SHA512),
        ];
        for (absent, usual) in pairs {
            let (head, null) = usual.as_ref().split_at(usual.as_ref().len() - 2);
            assert_eq!(absent.as_ref(), head);
            assert_eq!(null, [0x05, 0x00]);
        }
    }
}
