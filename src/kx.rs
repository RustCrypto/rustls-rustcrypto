use alloc::boxed::Box;
use core::fmt;

use crypto_common::Generate;
use rustls::crypto::{ActiveKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved};

/// The agreement algorithms, each a type of its own in the RustCrypto crates.
mod agreement {
    use alloc::boxed::Box;

    use super::Generate;

    #[derive(Clone, Copy)]
    pub(super) enum Algorithm {
        X25519,
        EcdhP256,
        EcdhP384,
    }

    pub(super) enum EphemeralPrivateKey {
        X25519(x25519_dalek::StaticSecret),
        EcdhP256(p256::ecdh::EphemeralSecret),
        EcdhP384(p384::ecdh::EphemeralSecret),
    }

    impl EphemeralPrivateKey {
        pub(super) fn generate(algorithm: Algorithm) -> Result<Self, ()> {
            let mut rng = getrandom::SysRng;
            Ok(match algorithm {
                Algorithm::X25519 => {
                    let seed = <[u8; 32]>::try_generate_from_rng(&mut rng).map_err(|_| ())?;
                    Self::X25519(x25519_dalek::StaticSecret::from(seed))
                }
                Algorithm::EcdhP256 => Self::EcdhP256(
                    p256::ecdh::EphemeralSecret::try_generate_from_rng(&mut rng).map_err(|_| ())?,
                ),
                Algorithm::EcdhP384 => Self::EcdhP384(
                    p384::ecdh::EphemeralSecret::try_generate_from_rng(&mut rng).map_err(|_| ())?,
                ),
            })
        }

        pub(super) fn compute_public_key(&self) -> Box<[u8]> {
            match self {
                Self::X25519(priv_key) => {
                    Box::from(x25519_dalek::PublicKey::from(priv_key).to_bytes())
                }
                Self::EcdhP256(priv_key) => p256::PublicKey::from(priv_key).to_sec1_bytes(),
                Self::EcdhP384(priv_key) => p384::PublicKey::from(priv_key).to_sec1_bytes(),
            }
        }

        /// Returns the shared secret with `peer`, or an error if `peer` is not a valid key
        /// or the secret is all zero.
        pub(super) fn agree_ephemeral(
            self,
            peer: &[u8],
        ) -> Result<rustls::crypto::SharedSecret, ()> {
            match self {
                Self::X25519(priv_key) => {
                    let peer: [u8; 32] = peer.try_into().map_err(|_| ())?;
                    let secret = priv_key.diffie_hellman(&peer.into());
                    // RFC 8446, section 7.4.2: an all-zero secret, from a point of small
                    // order, is refused.
                    if !secret.was_contributory() {
                        return Err(());
                    }
                    Ok(secret.as_ref().into())
                }
                Self::EcdhP256(priv_key) => {
                    let peer = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| ())?;
                    let secret = priv_key.diffie_hellman(&peer);
                    Ok(secret.raw_secret_bytes().as_slice().into())
                }
                Self::EcdhP384(priv_key) => {
                    let peer = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| ())?;
                    let secret = priv_key.diffie_hellman(&peer);
                    Ok(secret.raw_secret_bytes().as_slice().into())
                }
            }
        }
    }
}

/// A key-exchange group supported by the RustCrypto crates.
struct KxGroup {
    /// The IANA "TLS Supported Groups" name of the group
    name: NamedGroup,

    /// The corresponding agreement::Algorithm
    agreement_algorithm: agreement::Algorithm,

    /// Whether the algorithm is allowed by FIPS
    ///
    /// `SupportedKxGroup::fips()` is true if and only if the algorithm is allowed,
    /// _and_ the implementation is FIPS-validated.
    fips_allowed: bool,

    /// aws-lc-rs 1.9 and later accepts more formats of public keys than
    /// just uncompressed.
    ///
    /// That is not compatible with TLS:
    /// - TLS1.3 outlaws other encodings,
    /// - TLS1.2 negotiates other encodings (we only offer uncompressed), and
    ///   defaults to uncompressed if negotiation is not done.
    ///
    /// This function should return `true` if the basic shape of its argument
    /// is consistent with an uncompressed point encoding.  It does not need
    /// to verify that the point is on the curve (if the curve requires that
    /// for security); aws-lc-rs/ring must do that.
    pub_key_validator: fn(&[u8]) -> bool,
}

impl SupportedKxGroup for KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let priv_key = agreement::EphemeralPrivateKey::generate(self.agreement_algorithm)
            .map_err(|_| GetRandomFailed)?;

        let pub_key = priv_key.compute_public_key();

        Ok(Box::new(KeyExchange {
            name: self.name,
            priv_key,
            pub_key,
            pub_key_validator: self.pub_key_validator,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn fips(&self) -> bool {
        self.fips_allowed && crate::fips()
    }
}

impl fmt::Debug for KxGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.name.fmt(f)
    }
}

/// Ephemeral ECDH on curve25519 (see RFC7748)
pub static X25519: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::X25519,
    agreement_algorithm: agreement::Algorithm::X25519,

    // "Curves that are included in SP 800-186 but not included in SP 800-56Arev3 are
    //  not approved for key agreement. E.g., the ECDH X25519 and X448 key agreement
    //  schemes (defined in RFC 7748) that use Curve25519 and Curve448, respectively,
    //  are not compliant to SP 800-56Arev3."
    // -- <https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>
    fips_allowed: false,

    pub_key_validator: |point: &[u8]| point.len() == 32,
};

/// Ephemeral ECDH on secp256r1 (aka NIST-P256)
pub static SECP256R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp256r1,
    agreement_algorithm: agreement::Algorithm::EcdhP256,
    fips_allowed: true,
    pub_key_validator: uncompressed_point,
};

/// Ephemeral ECDH on secp384r1 (aka NIST-P384)
pub static SECP384R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp384r1,
    agreement_algorithm: agreement::Algorithm::EcdhP384,
    fips_allowed: true,
    pub_key_validator: uncompressed_point,
};

fn uncompressed_point(point: &[u8]) -> bool {
    // See `UncompressedPointRepresentation`, which is a retelling of
    // SEC1 section 2.3.3 "Elliptic-Curve-Point-to-Octet-String Conversion"
    // <https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.8.2>
    matches!(point.first(), Some(0x04))
}

/// An in-progress key exchange.  This has the algorithm,
/// our private key, and our public key.
struct KeyExchange {
    name: NamedGroup,
    priv_key: agreement::EphemeralPrivateKey,
    pub_key: Box<[u8]>,
    pub_key_validator: fn(&[u8]) -> bool,
}

impl ActiveKeyExchange for KeyExchange {
    /// Completes the key exchange, given the peer's public key.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if !(self.pub_key_validator)(peer) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        self.priv_key
            .agree_ephemeral(peer)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare.into())
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    /// Return the group being used.
    fn group(&self) -> NamedGroup {
        self.name
    }

    /// Return the public key being used.
    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    #[test]
    fn kxgroup_fmt_yields_name() {
        assert_eq!("X25519", format!("{:?}", super::X25519));
    }
}
