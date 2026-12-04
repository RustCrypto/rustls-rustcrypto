use paste::paste;
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{PublicKey, pkcs1v15, pss};
use sha2::{Sha256, Sha384, Sha512};
use signature::Verifier;

/// Smallest RSA modulus accepted for signature verification: 2048 bits, as in
/// rustls's ring / aws-lc-rs providers (1024-bit RSA is breakable today).
const MIN_RSA_BITS: u32 = 2048;
/// Largest accepted modulus (bounds the verification cost a peer can force).
const MAX_RSA_BITS: u32 = 8192;

fn check_modulus_bits(key: &PublicKey) -> Result<(), InvalidSignature> {
    let bits = key.n().bit_width();
    if (MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        Ok(())
    } else {
        Err(InvalidSignature)
    }
}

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
                        check_modulus_bits(&public_key)?;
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
#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = include_bytes!("../../tests/fixtures/rsa_msg.bin");

    #[test]
    fn rsa_1024_signature_is_refused() {
        let r = RSA_PKCS1_SHA256.verify_signature(
            include_bytes!("../../tests/fixtures/rsa1024_pub_pkcs1.der"),
            MSG,
            include_bytes!("../../tests/fixtures/rsa1024_sig_pkcs1_sha256.bin"),
        );
        assert!(r.is_err(), "1024-bit RSA must be rejected");
    }

    #[test]
    fn rsa_2048_signature_is_accepted() {
        let r = RSA_PKCS1_SHA256.verify_signature(
            include_bytes!("../../tests/fixtures/rsa2048_pub_pkcs1.der"),
            MSG,
            include_bytes!("../../tests/fixtures/rsa2048_sig_pkcs1_sha256.bin"),
        );
        assert!(r.is_ok(), "valid 2048-bit RSA signature must verify");
    }
}
