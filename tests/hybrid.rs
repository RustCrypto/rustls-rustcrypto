#![cfg(feature = "ml-kem")]

use rustls::crypto::{SupportedKxGroup, aws_lc_rs};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const CLIENT_SHARE_LEN: usize = 1184 + 32;
const SERVER_SHARE_LEN: usize = 1088 + 32;

fn setup_ours() -> &'static dyn SupportedKxGroup {
    rustls_rustcrypto::default_provider()
        .kx_groups
        .into_iter()
        .find(|group| group.name() == NamedGroup::X25519MLKEM768)
        .unwrap()
}

fn setup_client_share() -> Vec<u8> {
    setup_ours().start().unwrap().pub_key().to_vec()
}

fn invalid_key_share() -> Option<Error> {
    Some(Error::from(PeerMisbehaved::InvalidKeyShare))
}

#[test]
fn x25519mlkem768_shares_and_secret_have_the_draft_lengths() {
    let client = setup_ours().start().unwrap();
    let server = setup_ours().start_and_complete(client.pub_key()).unwrap();

    assert_eq!(client.pub_key().len(), CLIENT_SHARE_LEN);
    assert_eq!(server.pub_key.len(), SERVER_SHARE_LEN);
    assert_eq!(server.secret.secret_bytes().len(), 64);
    let client_secret = client.complete(&server.pub_key).unwrap();
    assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
}

#[test]
fn x25519mlkem768_client_agrees_with_an_aws_lc_rs_server() {
    let client = setup_ours().start().unwrap();
    let server = aws_lc_rs::kx_group::X25519MLKEM768
        .start_and_complete(client.pub_key())
        .unwrap();

    let client_secret = client.complete(&server.pub_key).unwrap();
    assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
}

#[test]
fn x25519mlkem768_server_agrees_with_an_aws_lc_rs_client() {
    let client = aws_lc_rs::kx_group::X25519MLKEM768.start().unwrap();
    let server = setup_ours().start_and_complete(client.pub_key()).unwrap();

    let client_secret = client.complete(&server.pub_key).unwrap();
    assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
}

#[test]
fn x25519mlkem768_server_refuses_a_client_share_of_the_wrong_length() {
    let share = setup_client_share();
    let mut long = share.clone();
    long.push(0);

    for share in [&share[..CLIENT_SHARE_LEN - 1], &long] {
        let outcome = setup_ours().start_and_complete(share);
        assert_eq!(outcome.err(), invalid_key_share());
    }
}

#[test]
fn x25519mlkem768_client_refuses_a_server_share_of_the_wrong_length() {
    let client_share = setup_client_share();
    let server = setup_ours().start_and_complete(&client_share).unwrap();
    let mut long = server.pub_key.clone();
    long.push(0);

    for share in [&server.pub_key[..SERVER_SHARE_LEN - 1], &long] {
        let outcome = setup_ours().start().unwrap().complete(share);
        assert_eq!(outcome.err(), invalid_key_share());
    }
}

#[test]
fn x25519mlkem768_server_refuses_an_encapsulation_key_coefficient_of_q() {
    let mut first = setup_client_share();
    first[0] = 0x01;
    first[1] = (first[1] & 0xf0) | 0x0d;
    let mut last = setup_client_share();
    last[1150] = (last[1150] & 0x0f) | 0x10;
    last[1151] = 0xd0;

    for share in [first, last] {
        let outcome = setup_ours().start_and_complete(&share);
        assert_eq!(outcome.err(), invalid_key_share());
    }
}

#[test]
fn x25519mlkem768_server_refuses_an_all_zero_x25519_share() {
    let mut share = setup_client_share();
    share[1184..].fill(0);

    let outcome = setup_ours().start_and_complete(&share);
    assert_eq!(outcome.err(), invalid_key_share());
}

#[test]
fn x25519mlkem768_client_refuses_an_all_zero_x25519_share() {
    let client = setup_ours().start().unwrap();
    let mut share = setup_ours()
        .start_and_complete(client.pub_key())
        .unwrap()
        .pub_key;
    share[1088..].fill(0);

    assert_eq!(client.complete(&share).err(), invalid_key_share());
}

#[test]
fn x25519mlkem768_offers_its_own_x25519_share_as_the_hybrid_component() {
    let client = setup_ours().start().unwrap();
    let (group, share) = client.hybrid_component().unwrap();

    assert_eq!(group, NamedGroup::X25519);
    assert_eq!(share, &client.pub_key()[1184..]);
}

#[test]
fn x25519mlkem768_completes_its_hybrid_component_with_an_x25519_server() {
    let client = setup_ours().start().unwrap();
    let (_, share) = client.hybrid_component().unwrap();
    let server = aws_lc_rs::kx_group::X25519
        .start_and_complete(share)
        .unwrap();

    let client_secret = client.complete_hybrid_component(&server.pub_key).unwrap();
    assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
}

#[test]
fn x25519mlkem768_is_offered_in_tls13_only() {
    assert!(setup_ours().usable_for_version(ProtocolVersion::TLSv1_3));
    assert!(!setup_ours().usable_for_version(ProtocolVersion::TLSv1_2));
}
