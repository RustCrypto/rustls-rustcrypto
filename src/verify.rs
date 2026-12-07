use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;

#[cfg(feature = "ml-dsa")]
use self::composite::MLDSA65_ED25519_SHA512;
use self::ecdsa::{ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P384_SHA256, ECDSA_P384_SHA384};
use self::eddsa::ED25519;
#[cfg(feature = "ml-dsa")]
use self::mldsa::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
use self::rsa::{
    RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384,
    RSA_PSS_SHA512,
};

pub static ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ECDSA_P256_SHA256,
        ECDSA_P256_SHA384,
        ECDSA_P384_SHA256,
        ECDSA_P384_SHA384,
        ED25519,
        RSA_PSS_SHA256,
        RSA_PSS_SHA384,
        RSA_PSS_SHA512,
        RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA384,
        RSA_PKCS1_SHA512,
        #[cfg(feature = "ml-dsa")]
        ML_DSA_44,
        #[cfg(feature = "ml-dsa")]
        ML_DSA_65,
        #[cfg(feature = "ml-dsa")]
        ML_DSA_87,
        #[cfg(feature = "ml-dsa")]
        MLDSA65_ED25519_SHA512,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[ECDSA_P384_SHA384, ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[ECDSA_P256_SHA256, ECDSA_P384_SHA256],
        ),
        (SignatureScheme::ED25519, &[ED25519]),
        (SignatureScheme::RSA_PSS_SHA512, &[RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[RSA_PKCS1_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[RSA_PKCS1_SHA256]),
        #[cfg(feature = "ml-dsa")]
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        #[cfg(feature = "ml-dsa")]
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        #[cfg(feature = "ml-dsa")]
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
        #[cfg(feature = "ml-dsa")]
        (
            crate::composite::MLDSA65_ED25519_SHA512,
            &[MLDSA65_ED25519_SHA512],
        ),
    ],
};

#[cfg(feature = "ml-dsa")]
pub mod composite;
pub mod ecdsa;
pub mod eddsa;
#[cfg(feature = "ml-dsa")]
pub mod mldsa;
pub mod rsa;
