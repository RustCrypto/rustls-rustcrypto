use rustls::crypto::ActiveKeyExchange;
use rustls::{Error, NamedGroup, PeerMisbehaved};

fn setup_x25519() -> Box<dyn ActiveKeyExchange> {
    let provider = rustls_rustcrypto::default_provider();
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

#[test]
fn nist_groups_refuse_a_compressed_share_as_aws_lc_rs_does() {
    use p256::elliptic_curve::sec1::ToSec1Point;

    let scalar = p256::NonZeroScalar::new(p256::Scalar::from(7u64)).unwrap();
    let key = p256::PublicKey::from_secret_scalar(&scalar);
    let (point, uncompressed) = (key.to_sec1_point(true), key.to_sec1_point(false));
    let expected = Error::from(PeerMisbehaved::InvalidKeyShare);

    for provider in [
        rustls_rustcrypto::default_provider(),
        rustls::crypto::aws_lc_rs::default_provider(),
    ] {
        let mut groups = provider.kx_groups.iter();
        let group = groups
            .find(|group| group.name() == NamedGroup::secp256r1)
            .unwrap();
        let outcome = group.start().unwrap().complete(point.as_bytes());
        assert_eq!(outcome.err(), Some(expected.clone()));

        assert!(
            group
                .start()
                .unwrap()
                .complete(uncompressed.as_bytes())
                .is_ok()
        );
    }
}
