use der::Decode;
use digest::Digest;
use paste::paste;
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use signature::hazmat::PrehashVerifier;

/// The length of the largest field element, of P-521.
const FIELD_BYTES: usize = 66;

macro_rules! impl_generic_ecdsa_verifer {
    (
        $name:ident,
        $public_key_algo:expr,
        $signature_alg_id:expr,
        $verifying_key:ty,
        $signature:ty,
        $hash:ty,
        $bytes:expr
    ) => {
        paste! {
            #[allow(non_camel_case_types)]
            #[derive(Debug)]
            struct [<EcdsaVerifier_ $name>];

            impl SignatureVerificationAlgorithm for [<EcdsaVerifier_ $name>] {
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
                    let signature = <$signature>::from_der(signature).map_err(|_| InvalidSignature)?;
                    let verifying_key = <$verifying_key>::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
                    let digest = <$hash>::digest(&message);
                    // SEC 1, section 4.1.4: a digest shorter than the order counts as a number,
                    // so it is extended with zeros in front. `verify_prehash` refuses one below
                    // half the length, as SHA-256 is for P-521.
                    let mut prehash = [0; FIELD_BYTES];
                    let field: usize = prehash.len().min($bytes);
                    let tail = prehash.get_mut(..field).and_then(|bytes| {
                        bytes.get_mut(field.saturating_sub(digest.len())..)
                    });
                    let prehash = match tail {
                        Some(tail) if digest.len() < field => {
                            tail.copy_from_slice(&digest);
                            prehash.get(..field).unwrap_or_default()
                        }
                        _ => digest.as_slice(),
                    };
                    verifying_key
                        .verify_prehash(prehash, &signature)
                        .map_err(|_| InvalidSignature)
                }
            }

            pub const $name: &dyn SignatureVerificationAlgorithm = &[<EcdsaVerifier_ $name>];
        }
    };
}

impl_generic_ecdsa_verifer! {ECDSA_P256_SHA256, alg_id::ECDSA_P256, alg_id::ECDSA_SHA256, p256::ecdsa::VerifyingKey, p256::ecdsa::DerSignature, sha2::Sha256, 32}
impl_generic_ecdsa_verifer! {ECDSA_P256_SHA384, alg_id::ECDSA_P256, alg_id::ECDSA_SHA384, p256::ecdsa::VerifyingKey, p256::ecdsa::DerSignature, sha2::Sha384, 32}
impl_generic_ecdsa_verifer! {ECDSA_P256_SHA512, alg_id::ECDSA_P256, alg_id::ECDSA_SHA512, p256::ecdsa::VerifyingKey, p256::ecdsa::DerSignature, sha2::Sha512, 32}
impl_generic_ecdsa_verifer! {ECDSA_P384_SHA256, alg_id::ECDSA_P384, alg_id::ECDSA_SHA256, p384::ecdsa::VerifyingKey, p384::ecdsa::DerSignature, sha2::Sha256, 48}
impl_generic_ecdsa_verifer! {ECDSA_P384_SHA384, alg_id::ECDSA_P384, alg_id::ECDSA_SHA384, p384::ecdsa::VerifyingKey, p384::ecdsa::DerSignature, sha2::Sha384, 48}
impl_generic_ecdsa_verifer! {ECDSA_P384_SHA512, alg_id::ECDSA_P384, alg_id::ECDSA_SHA512, p384::ecdsa::VerifyingKey, p384::ecdsa::DerSignature, sha2::Sha512, 48}
impl_generic_ecdsa_verifer! {ECDSA_P521_SHA256, alg_id::ECDSA_P521, alg_id::ECDSA_SHA256, p521::ecdsa::VerifyingKey, p521::ecdsa::DerSignature, sha2::Sha256, 66}
impl_generic_ecdsa_verifer! {ECDSA_P521_SHA384, alg_id::ECDSA_P521, alg_id::ECDSA_SHA384, p521::ecdsa::VerifyingKey, p521::ecdsa::DerSignature, sha2::Sha384, 66}
impl_generic_ecdsa_verifer! {ECDSA_P521_SHA512, alg_id::ECDSA_P521, alg_id::ECDSA_SHA512, p521::ecdsa::VerifyingKey, p521::ecdsa::DerSignature, sha2::Sha512, 66}
