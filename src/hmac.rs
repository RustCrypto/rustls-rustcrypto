use alloc::boxed::Box;

use digest::Digest;
use hmac::{KeyInit, Mac};
use rustls::crypto;
use sha2::{Sha256, Sha384, Sha512};

pub(crate) static HMAC_SHA256: Hmac = Hmac(Algorithm::Sha256);
pub(crate) static HMAC_SHA384: Hmac = Hmac(Algorithm::Sha384);
pub(crate) static HMAC_SHA512: Hmac = Hmac(Algorithm::Sha512);

pub(crate) struct Hmac(Algorithm);

impl crypto::hmac::Hmac for Hmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn crypto::hmac::Key> {
        Box::new(Key::new(self.0, key))
    }

    fn hash_output_len(&self) -> usize {
        self.0.output_len()
    }

    fn fips(&self) -> bool {
        super::fips()
    }
}

// The RustCrypto crates have a type per digest, where aws-lc-rs has one `hmac::Algorithm`.
#[derive(Clone, Copy)]
enum Algorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn output_len(self) -> usize {
        match self {
            Self::Sha256 => <Sha256 as Digest>::output_size(),
            Self::Sha384 => <Sha384 as Digest>::output_size(),
            Self::Sha512 => <Sha512 as Digest>::output_size(),
        }
    }
}

enum Key {
    Sha256(hmac::Hmac<Sha256>),
    Sha384(hmac::Hmac<Sha384>),
    Sha512(hmac::Hmac<Sha512>),
}

impl Key {
    fn new(algorithm: Algorithm, key: &[u8]) -> Self {
        match algorithm {
            Algorithm::Sha256 => Self::Sha256(new_mac(key)),
            Algorithm::Sha384 => Self::Sha384(new_mac(key)),
            Algorithm::Sha512 => Self::Sha512(new_mac(key)),
        }
    }
}

impl crypto::hmac::Key for Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> crypto::hmac::Tag {
        match self {
            Self::Sha256(key) => sign_concat(key, first, middle, last),
            Self::Sha384(key) => sign_concat(key, first, middle, last),
            Self::Sha512(key) => sign_concat(key, first, middle, last),
        }
    }

    fn tag_len(&self) -> usize {
        match self {
            Self::Sha256(_) => Algorithm::Sha256.output_len(),
            Self::Sha384(_) => Algorithm::Sha384.output_len(),
            Self::Sha512(_) => Algorithm::Sha512.output_len(),
        }
    }
}

fn new_mac<M: Mac + KeyInit>(key: &[u8]) -> M {
    // HMAC accepts a key of any length, so this never fails.
    #[allow(clippy::unwrap_used)]
    <M as KeyInit>::new_from_slice(key).unwrap()
}

fn sign_concat<M: Mac + Clone>(
    key: &M,
    first: &[u8],
    middle: &[&[u8]],
    last: &[u8],
) -> crypto::hmac::Tag {
    let mut ctx = key.clone();
    ctx.update(first);
    for d in middle {
        ctx.update(d);
    }
    ctx.update(last);
    crypto::hmac::Tag::new(&ctx.finalize().into_bytes())
}
