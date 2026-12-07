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

const LOW_ORDER_SHARES: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

#[test]
fn x25519_refuses_every_low_order_share_that_aws_lc_rs_refuses() {
    let expected = Error::from(PeerMisbehaved::InvalidKeyShare);

    for provider in [
        rustls_rustcrypto::default_provider(),
        rustls::crypto::aws_lc_rs::default_provider(),
    ] {
        let mut groups = provider.kx_groups.iter();
        let group = groups
            .find(|group| group.name() == NamedGroup::X25519)
            .unwrap();
        for share in LOW_ORDER_SHARES {
            let outcome = group.start().unwrap().complete(&share);
            assert_eq!(outcome.err(), Some(expected.clone()), "{share:02x?}");
        }
    }
}
