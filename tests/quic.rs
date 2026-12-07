use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::crypto::ring;
use rustls::crypto::tls13::OkmBlock;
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

fn expand_label<const N: usize>(suite: &Tls13CipherSuite, secret: &[u8], label: &[u8]) -> [u8; N] {
    let expander = suite.hkdf_provider.expander_for_okm(&OkmBlock::new(secret));
    let mut output = [0; N];
    let info: [&[u8]; 5] = [
        &(N as u16).to_be_bytes(),
        &[(6 + label.len()) as u8],
        b"tls13 ",
        label,
        &[0],
    ];
    expander.expand_slice(&info, &mut output).unwrap();
    output
}

#[test]
fn chacha20_short_packet_matches_rfc9369_appendix_a5() {
    let secret = [
        0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00,
        0xa1, 0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21,
        0x63, 0x2b,
    ];
    let expected = [
        0x55, 0x58, 0xb1, 0xc6, 0x0a, 0xe7, 0xb6, 0xb9, 0x32, 0xbc, 0x27, 0xd7, 0x86, 0xf4, 0xbc,
        0x2b, 0xb2, 0x0f, 0x21, 0x62, 0xba,
    ];

    let (suite, quic) =
        setup_suite(rustls_rustcrypto::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256);
    let packet_key = quic.packet_key(
        AeadKey::from(expand_label::<32>(suite, &secret, b"quicv2 key")),
        Iv::from(expand_label::<12>(suite, &secret, b"quicv2 iv")),
    );
    let header_key = quic.header_protection_key(AeadKey::from(expand_label::<32>(
        suite,
        &secret,
        b"quicv2 hp",
    )));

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
fn aes128_server_initial_matches_rfc9369_appendix_a3() {
    let icid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let (suite, quic) = setup_suite(rustls_rustcrypto::cipher_suite::TLS13_AES_128_GCM_SHA256);
    let server = Keys::initial(Version::V2, suite, quic, &icid, Side::Server);
    let mut server_payload = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03,
        0xee, 0xfc, 0xe7, 0xf7, 0xb3, 0x7b, 0xa1, 0xd1, 0x63, 0x2e, 0x96, 0x67, 0x78, 0x25, 0xdd,
        0xf7, 0x39, 0x88, 0xcf, 0xc7, 0x98, 0x25, 0xdf, 0x56, 0x6d, 0xc5, 0x43, 0x0b, 0x9a, 0x04,
        0x5a, 0x12, 0x00, 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00,
        0x20, 0x9d, 0x3c, 0x94, 0x0d, 0x89, 0x69, 0x0b, 0x84, 0xd0, 0x8a, 0x60, 0x99, 0x3c, 0x14,
        0x4e, 0xca, 0x68, 0x4d, 0x10, 0x81, 0x28, 0x7c, 0x83, 0x4d, 0x53, 0x11, 0xbc, 0xf3, 0x2b,
        0xb9, 0xda, 0x1a, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
    ];
    let mut server_header = [
        0xd1, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x00, 0x40, 0x75, 0x00, 0x01,
    ];
    let tag = server
        .local
        .packet
        .encrypt_in_place(1, &server_header, &mut server_payload)
        .unwrap();
    let (first, rest) = server_header.split_at_mut(1);
    let rest_len = rest.len();
    server
        .local
        .header
        .encrypt_in_place(
            &server_payload[2..18],
            &mut first[0],
            &mut rest[rest_len - 2..],
        )
        .unwrap();
    let mut server_packet = server_header.to_vec();
    server_packet.extend(server_payload);
    server_packet.extend(tag.as_ref());
    let expected_server_packet = [
        0xdc, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x00, 0x40, 0x75, 0xd9, 0x2f, 0xaa, 0xf1, 0x6f, 0x05, 0xd8, 0xa4, 0x39, 0x8c, 0x47, 0x08,
        0x96, 0x98, 0xba, 0xee, 0xa2, 0x6b, 0x91, 0xeb, 0x76, 0x1d, 0x9b, 0x89, 0x23, 0x7b, 0xbf,
        0x87, 0x26, 0x30, 0x17, 0x91, 0x53, 0x58, 0x23, 0x00, 0x35, 0xf7, 0xfd, 0x39, 0x45, 0xd8,
        0x89, 0x65, 0xcf, 0x17, 0xf9, 0xaf, 0x6e, 0x16, 0x88, 0x6c, 0x61, 0xbf, 0xc7, 0x03, 0x10,
        0x6f, 0xba, 0xf3, 0xcb, 0x4c, 0xfa, 0x52, 0x38, 0x2d, 0xd1, 0x6a, 0x39, 0x3e, 0x42, 0x75,
        0x75, 0x07, 0x69, 0x80, 0x75, 0xb2, 0xc9, 0x84, 0xc7, 0x07, 0xf0, 0xa0, 0x81, 0x2d, 0x8c,
        0xd5, 0xa6, 0x88, 0x1e, 0xaf, 0x21, 0xce, 0xda, 0x98, 0xf4, 0xbd, 0x23, 0xf6, 0xfe, 0x1a,
        0x3e, 0x2c, 0x43, 0xed, 0xd9, 0xce, 0x7c, 0xa8, 0x4b, 0xed, 0x85, 0x21, 0xe2, 0xe1, 0x40,
    ];
    assert_eq!(server_packet[..], expected_server_packet[..]);
}
