use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use signature::Verifier;

use crate::composite::{
    ALG_ID, LABEL, ML_DSA_PUBLIC_KEY_LEN, ML_DSA_SIGNATURE_LEN, message_representative,
};

#[derive(Debug)]
struct MlDsa65Ed25519Verify;

impl SignatureVerificationAlgorithm for MlDsa65Ed25519Verify {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        ALG_ID
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        ALG_ID
    }

    fn verify_signature(
        &self,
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
            Signature::<MlDsa65>::try_from(ml_dsa_signature).map_err(|_| InvalidSignature)?;
        let ed25519_key = ed25519_key.try_into().map_err(|_| InvalidSignature)?;
        let ed25519_key =
            ed25519_dalek::VerifyingKey::from_bytes(ed25519_key).map_err(|_| InvalidSignature)?;
        let ed25519_signature = ed25519_dalek::Signature::from_slice(ed25519_signature)
            .map_err(|_| InvalidSignature)?;

        let representative = message_representative(message);
        let is_ml_dsa_valid = VerifyingKey::<MlDsa65>::decode(&ml_dsa_key).verify_with_context(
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
}

pub const MLDSA65_ED25519_SHA512: &dyn SignatureVerificationAlgorithm = &MlDsa65Ed25519Verify;
