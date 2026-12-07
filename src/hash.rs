use alloc::boxed::Box;

use digest::Digest;
use rustls::crypto;
use rustls::crypto::hash::HashAlgorithm;
use sha2::{Sha256, Sha384};

pub(crate) static SHA256: Hash = Hash(Algorithm::Sha256, HashAlgorithm::SHA256);
pub(crate) static SHA384: Hash = Hash(Algorithm::Sha384, HashAlgorithm::SHA384);

pub(crate) struct Hash(Algorithm, HashAlgorithm);

impl crypto::hash::Hash for Hash {
    fn start(&self) -> Box<dyn crypto::hash::Context> {
        Box::new(Context::new(self.0))
    }

    fn hash(&self, bytes: &[u8]) -> crypto::hash::Output {
        let mut ctx = Context::new(self.0);
        ctx.update(bytes);
        ctx.finish()
    }

    fn output_len(&self) -> usize {
        match self.0 {
            Algorithm::Sha256 => <Sha256 as Digest>::output_size(),
            Algorithm::Sha384 => <Sha384 as Digest>::output_size(),
        }
    }

    fn algorithm(&self) -> HashAlgorithm {
        self.1
    }

    fn fips(&self) -> bool {
        super::fips()
    }
}

// The RustCrypto crates have a type per digest, where aws-lc-rs has one `digest::Algorithm`.
#[derive(Clone, Copy)]
enum Algorithm {
    Sha256,
    Sha384,
}

#[derive(Clone)]
enum Context {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Context {
    fn new(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Sha256 => Self::Sha256(Sha256::new()),
            Algorithm::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(ctx) => ctx.update(data),
            Self::Sha384(ctx) => ctx.update(data),
        }
    }

    fn finish(self) -> crypto::hash::Output {
        match self {
            Self::Sha256(ctx) => crypto::hash::Output::new(&ctx.finalize()),
            Self::Sha384(ctx) => crypto::hash::Output::new(&ctx.finalize()),
        }
    }
}

impl crypto::hash::Context for Context {
    fn fork_finish(&self) -> crypto::hash::Output {
        self.clone().finish()
    }

    fn fork(&self) -> Box<dyn crypto::hash::Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> crypto::hash::Output {
        (*self).finish()
    }

    fn update(&mut self, data: &[u8]) {
        Self::update(self, data);
    }
}
