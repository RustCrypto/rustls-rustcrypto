//! The signature verification algorithms, under the names webpki gives them for aws-lc-rs.

#[cfg(feature = "ml-dsa")]
pub use self::composite::MLDSA65_ED25519_SHA512;
pub use self::ecdsa::{
    ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P256_SHA512, ECDSA_P384_SHA256, ECDSA_P384_SHA384,
    ECDSA_P384_SHA512, ECDSA_P521_SHA256, ECDSA_P521_SHA384, ECDSA_P521_SHA512,
};
pub use self::eddsa::ED25519;
#[cfg(feature = "ml-dsa")]
pub use self::mldsa::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
pub use self::rsa::{
    RSA_PKCS1_SHA256 as RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_SHA256_ABSENT_PARAMS as RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    RSA_PKCS1_SHA384 as RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_SHA384_ABSENT_PARAMS as RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    RSA_PKCS1_SHA512 as RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_SHA512_ABSENT_PARAMS as RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    RSA_PSS_SHA256 as RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    RSA_PSS_SHA384 as RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    RSA_PSS_SHA512 as RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
};

#[cfg(feature = "ml-dsa")]
pub mod composite;
pub mod ecdsa;
pub mod eddsa;
#[cfg(feature = "ml-dsa")]
pub mod mldsa;
pub mod rsa;
