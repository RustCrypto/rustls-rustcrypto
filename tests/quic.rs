use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::crypto::ring;
use rustls::quic::{Algorithm, DirectionalKeys, Keys, Version};
use rustls::{Side, SupportedCipherSuite, Tls13CipherSuite};

const KEY: [u8; 32] = [0x5a; 32];
const IV: [u8; 12] = [0xc3; 12];
const HEADER: &[u8] = &[0x42, 0x00, 0xbf, 0xf4];
const PLAIN: &[u8] = b"an example payload longer than a sample";
const PACKET_NUMBER: u64 = 654_360_564;
const PATH_ID: u32 = 7;

fn setup_suite(suite: SupportedCipherSuite) -> (&'static Tls13CipherSuite, &'static dyn Algorithm) {
    let suite = suite.tls13().unwrap();
    (suite, suite.quic.unwrap())
}

fn assert_directions_interoperate(sender: &DirectionalKeys, receiver: &DirectionalKeys) {
    let mut packet = PLAIN.to_vec();
    let tag = sender
        .packet
        .encrypt_in_place(PACKET_NUMBER, HEADER, &mut packet)
        .unwrap();
    assert_ne!(packet, PLAIN);
    packet.extend_from_slice(tag.as_ref());
    let plain = receiver
        .packet
        .decrypt_in_place(PACKET_NUMBER, HEADER, &mut packet)
        .unwrap();
    assert_eq!(plain, PLAIN);

    let mut packet = PLAIN.to_vec();
    let tag = sender
        .packet
        .encrypt_in_place_for_path(PATH_ID, PACKET_NUMBER, HEADER, &mut packet)
        .unwrap();
    packet.extend_from_slice(tag.as_ref());
    let plain = receiver
        .packet
        .decrypt_in_place_for_path(PATH_ID, PACKET_NUMBER, HEADER, &mut packet)
        .unwrap();
    assert_eq!(plain, PLAIN);

    for first_plain in [0xc3u8, 0x43] {
        let sample = &PLAIN[..sender.header.sample_len()];
        let mut first = first_plain;
        let mut packet_number = [0x01, 0x02, 0x03, 0x04];
        sender
            .header
            .encrypt_in_place(sample, &mut first, &mut packet_number)
            .unwrap();
        assert_ne!(packet_number, [0x01, 0x02, 0x03, 0x04]);
        receiver
            .header
            .decrypt_in_place(sample, &mut first, &mut packet_number)
            .unwrap();
        assert_eq!(first, first_plain);
        assert_eq!(packet_number, [0x01, 0x02, 0x03, 0x04]);
    }
}

fn assert_matches_ring(ours: SupportedCipherSuite, theirs: SupportedCipherSuite) {
    let (_, ours) = setup_suite(ours);
    let (_, theirs) = setup_suite(theirs);
    assert_eq!(ours.aead_key_len(), KEY.len());

    let sender = DirectionalKeys {
        header: ours.header_protection_key(AeadKey::from(KEY)),
        packet: ours.packet_key(AeadKey::from(KEY), Iv::from(IV)),
    };
    let receiver = DirectionalKeys {
        header: theirs.header_protection_key(AeadKey::from(KEY)),
        packet: theirs.packet_key(AeadKey::from(KEY), Iv::from(IV)),
    };
    assert_directions_interoperate(&sender, &receiver);
    assert_directions_interoperate(&receiver, &sender);

    assert_eq!(sender.packet.tag_len(), receiver.packet.tag_len());
    assert_eq!(
        sender.packet.confidentiality_limit(),
        receiver.packet.confidentiality_limit()
    );
    assert_eq!(
        sender.packet.integrity_limit(),
        receiver.packet.integrity_limit()
    );
}

#[test]
fn aes128_initial_keys_interoperate_with_ring() {
    let connection_id = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let (suite, quic) = setup_suite(rustls_rustcrypto::cipher_suite::TLS13_AES_128_GCM_SHA256);
    let client = Keys::initial(Version::V1, suite, quic, &connection_id, Side::Client);
    let (suite, quic) = setup_suite(ring::cipher_suite::TLS13_AES_128_GCM_SHA256);
    let server = Keys::initial(Version::V1, suite, quic, &connection_id, Side::Server);

    assert_directions_interoperate(&client.local, &server.remote);
    assert_directions_interoperate(&server.local, &client.remote);
}

#[test]
fn aes256_keys_interoperate_with_ring() {
    assert_matches_ring(
        rustls_rustcrypto::cipher_suite::TLS13_AES_256_GCM_SHA384,
        ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
    );
}

#[test]
fn chacha20_keys_interoperate_with_ring() {
    assert_matches_ring(
        rustls_rustcrypto::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    );
}

#[test]
fn chacha20_short_packet_matches_rfc9001_appendix_a5() {
    let key = [
        0xc6, 0xd9, 0x8f, 0xf3, 0x44, 0x1c, 0x3f, 0xe1, 0xb2, 0x18, 0x20, 0x94, 0xf6, 0x9c, 0xaa,
        0x2e, 0xd4, 0xb7, 0x16, 0xb6, 0x54, 0x88, 0x96, 0x0a, 0x7a, 0x98, 0x49, 0x79, 0xfb, 0x23,
        0xe1, 0xc8,
    ];
    let iv = [
        0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1, 0x44,
    ];
    let header_key = [
        0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2, 0x1f, 0x48, 0x89, 0x17, 0xa4, 0xfc, 0x8f,
        0x1b, 0x73, 0x57, 0x36, 0x85, 0x60, 0x85, 0x97, 0xd0, 0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7,
        0xa7, 0xa4,
    ];
    let expected = [
        0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d,
        0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb,
    ];

    let (_, quic) = setup_suite(rustls_rustcrypto::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256);
    let packet_key = quic.packet_key(AeadKey::from(key), Iv::from(iv));
    let header_key = quic.header_protection_key(AeadKey::from(header_key));

    let mut packet = vec![0x42, 0x00, 0xbf, 0xf4, 0x01];
    let (header, payload) = packet.split_at_mut(4);
    let tag = packet_key
        .encrypt_in_place(PACKET_NUMBER, header, payload)
        .unwrap();
    packet.extend_from_slice(tag.as_ref());

    let (header, sample) = packet.split_at_mut(5);
    let (first, packet_number) = header.split_at_mut(1);
    header_key
        .encrypt_in_place(
            &sample[..header_key.sample_len()],
            &mut first[0],
            packet_number,
        )
        .unwrap();

    assert_eq!(packet, expected);
}

#[test]
fn packet_key_rejects_modified_and_short_packets() {
    let (_, quic) = setup_suite(rustls_rustcrypto::cipher_suite::TLS13_AES_256_GCM_SHA384);
    let packet_key = quic.packet_key(AeadKey::from(KEY), Iv::from(IV));

    let mut packet = PLAIN.to_vec();
    let tag = packet_key
        .encrypt_in_place(PACKET_NUMBER, HEADER, &mut packet)
        .unwrap();
    packet.extend_from_slice(tag.as_ref());
    packet[0] ^= 1;
    assert!(
        packet_key
            .decrypt_in_place(PACKET_NUMBER, HEADER, &mut packet)
            .is_err()
    );

    let mut short = [0u8; 15];
    assert!(
        packet_key
            .decrypt_in_place(PACKET_NUMBER, HEADER, &mut short)
            .is_err()
    );
}
