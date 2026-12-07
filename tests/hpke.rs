#![cfg(feature = "std")]

use rustls::crypto::aws_lc_rs;
use rustls::crypto::hpke::{Hpke, HpkePrivateKey, HpkePublicKey};
use rustls_rustcrypto::hpke;

const INFO: &[u8] = b"info";
const AAD: &[u8] = b"aad";
const MESSAGES: [&[u8]; 2] = [b"message 0", b"message 1"];

fn setup_suite_pairs() -> impl Iterator<Item = (&'static dyn Hpke, &'static dyn Hpke)> {
    hpke::ALL_SUPPORTED_SUITES.iter().map(|ours| {
        let theirs = aws_lc_rs::hpke::ALL_SUPPORTED_SUITES
            .iter()
            .find(|theirs| theirs.suite() == ours.suite())
            .unwrap();
        (*ours, *theirs)
    })
}

fn assert_opens(
    sealer: &dyn Hpke,
    opener: &dyn Hpke,
    (public_key, private_key): (HpkePublicKey, HpkePrivateKey),
) {
    let (enc, mut sealing) = sealer.setup_sealer(INFO, &public_key).unwrap();
    let mut opening = opener.setup_opener(&enc, INFO, &private_key).unwrap();
    for message in MESSAGES {
        let ciphertext = sealing.seal(AAD, message).unwrap();
        let opened = opening.open(AAD, &ciphertext).unwrap();
        assert_eq!(opened, message, "{:?}", sealer.suite());
    }
}

#[test]
fn suites_are_those_of_aws_lc_rs_in_the_same_order() {
    let ours: Vec<_> = hpke::ALL_SUPPORTED_SUITES
        .iter()
        .map(|suite| suite.suite())
        .collect();
    let theirs: Vec<_> = aws_lc_rs::hpke::ALL_SUPPORTED_SUITES
        .iter()
        .map(|suite| suite.suite())
        .collect();

    assert_eq!(ours.len(), 12);
    assert_eq!(ours, theirs);
}

#[test]
fn aws_lc_rs_opens_what_we_seal_to_a_key_pair_of_either_side() {
    for (ours, theirs) in setup_suite_pairs() {
        assert_opens(ours, theirs, ours.generate_key_pair().unwrap());
        assert_opens(ours, theirs, theirs.generate_key_pair().unwrap());
    }
}

#[test]
fn we_open_what_aws_lc_rs_seals_to_a_key_pair_of_either_side() {
    for (ours, theirs) in setup_suite_pairs() {
        assert_opens(theirs, ours, ours.generate_key_pair().unwrap());
        assert_opens(theirs, ours, theirs.generate_key_pair().unwrap());
    }
}
