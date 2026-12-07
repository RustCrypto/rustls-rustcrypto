#[cfg(feature = "alloc")]
use alloc::boxed::Box;

use crypto_common::OutputSizeUser;
use hmac::{KeyInit, Mac};
use paste::paste;
use rustls::crypto;
use sha2::{Sha256, Sha384, Sha512};

macro_rules! impl_hmac {
    (
        $name: ident,
        $ty: ty
    ) => {
        paste! {
            #[allow(non_camel_case_types)]
            struct [<Hmac_ $ty>];

            impl crypto::hmac::Hmac for [<Hmac_ $ty>] {
                fn with_key(&self, key: &[u8]) -> Box<dyn crypto::hmac::Key> {
                    // HMAC accepts a key of any length, so this never fails.
                    Box::new([<HmacKey_ $ty>](
                        hmac::Hmac::<$ty>::new_from_slice(key).unwrap(),
                    ))
                }

                fn fips(&self) -> bool {
                    crate::fips()
                }

                fn hash_output_len(&self) -> usize {
                    $ty::output_size()
                }
            }

            #[allow(non_camel_case_types)]
            struct [<HmacKey_ $ty>](hmac::Hmac<$ty>);

            impl crypto::hmac::Key for [<HmacKey_ $ty>] {
                fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> crypto::hmac::Tag {
                    let mut ctx = self.0.clone();
                    ctx.update(first);
                    for m in middle {
                        ctx.update(m);
                    }
                    ctx.update(last);
                    crypto::hmac::Tag::new(ctx.finalize().into_bytes().as_slice())
                }

                fn tag_len(&self) -> usize {
                    $ty::output_size()
                }
            }
            pub const $name: &dyn crypto::hmac::Hmac = &[<Hmac_ $ty>];
        }
    };
}

impl_hmac! {SHA256, Sha256}
impl_hmac! {SHA384, Sha384}
impl_hmac! {SHA512, Sha512}
