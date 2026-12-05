use rustls::crypto::{ActiveKeyExchange, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};

fn setup_x25519() -> Box<dyn ActiveKeyExchange> {
    let provider = rustls_rustcrypto::provider();
    let group = provider
        .kx_groups
        .iter()
        .find(|group| group.name() == NamedGroup::X25519)
        .unwrap();
    group.start().unwrap()
}

#[test]
fn x25519_peers_agree_on_the_secret() {
    let (client, server) = (setup_x25519(), setup_x25519());
    let (client_share, server_share) = (client.pub_key().to_vec(), server.pub_key().to_vec());
    let client_secret = client.complete(&server_share).unwrap();
    let server_secret = server.complete(&client_share).unwrap();
    assert_eq!(client_secret.secret_bytes(), server_secret.secret_bytes());
}

#[test]
fn x25519_refuses_a_share_of_small_order() {
    let mut one = [0; 32];
    one[0] = 1;
    for share in [[0; 32], one] {
        let outcome = setup_x25519().complete(&share);
        let expected = Error::from(PeerMisbehaved::InvalidKeyShare);
        assert_eq!(outcome.err(), Some(expected));
    }
}

#[test]
fn x25519_refuses_a_share_of_the_wrong_length() {
    let outcome = setup_x25519().complete(&[9; 31]);
    assert_eq!(
        outcome.err(),
        Some(Error::from(PeerMisbehaved::InvalidKeyShare))
    );
}
