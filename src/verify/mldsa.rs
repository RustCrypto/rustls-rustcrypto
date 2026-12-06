use core::marker::PhantomData;

use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};

#[derive(Debug)]
struct MlDsaVerify<P> {
    alg_id: AlgorithmIdentifier,
    params: PhantomData<P>,
}

impl<P> SignatureVerificationAlgorithm for MlDsaVerify<P>
where
    P: MlDsaParams + core::fmt::Debug + Send + Sync,
{
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let public_key =
            EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| InvalidSignature)?;
        let signature = Signature::<P>::try_from(signature).map_err(|_| InvalidSignature)?;
        // draft-ietf-tls-mldsa requires pure ML-DSA with an empty context.
        VerifyingKey::<P>::decode(&public_key)
            .verify_with_context(message, &[], &signature)
            .then_some(())
            .ok_or(InvalidSignature)
    }
}

pub const ML_DSA_44: &dyn SignatureVerificationAlgorithm = &MlDsaVerify::<MlDsa44> {
    alg_id: alg_id::ML_DSA_44,
    params: PhantomData,
};

pub const ML_DSA_65: &dyn SignatureVerificationAlgorithm = &MlDsaVerify::<MlDsa65> {
    alg_id: alg_id::ML_DSA_65,
    params: PhantomData,
};

pub const ML_DSA_87: &dyn SignatureVerificationAlgorithm = &MlDsaVerify::<MlDsa87> {
    alg_id: alg_id::ML_DSA_87,
    params: PhantomData,
};
