//! The parts of Composite ML-DSA (RFC 10073) that signing and verification share.

use pki_types::AlgorithmIdentifier;
use rustls::SignatureScheme;
use sha2::{Digest, Sha512};

/// The `mldsa65_ed25519_sha512` scheme of draft-ietf-tls-composite-mldsa.
///
/// The draft has no number for it yet, so this one is from the private-use range.
pub const MLDSA65_ED25519_SHA512: SignatureScheme = SignatureScheme::Unknown(0xfe19);

/// `id-MLDSA65-Ed25519-SHA512`, 1.3.6.1.5.5.7.6.48, without parameters.
pub(crate) const ALG_ID: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30]);

/// The label of the algorithm, also the context of its ML-DSA component.
pub(crate) const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

pub(crate) const ML_DSA_PUBLIC_KEY_LEN: usize = 1952;
pub(crate) const ML_DSA_SIGNATURE_LEN: usize = 3309;

const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
const REPRESENTATIVE_LEN: usize = PREFIX.len() + LABEL.len() + 1 + 64;

/// Returns `M'` of RFC 10073, Section 3.2, for an empty context, as TLS requires.
pub(crate) fn message_representative(message: &[u8]) -> [u8; REPRESENTATIVE_LEN] {
    let digest = Sha512::digest(message);
    let context_len = [0];
    let parts = PREFIX
        .iter()
        .chain(LABEL)
        .chain(&context_len)
        .chain(digest.iter());

    let mut representative = [0; REPRESENTATIVE_LEN];
    for (byte, part) in representative.iter_mut().zip(parts) {
        *byte = *part;
    }
    representative
}
