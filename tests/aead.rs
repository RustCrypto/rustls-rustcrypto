use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, Iv, MessageDecrypter, MessageEncrypter, OutboundPlainMessage,
    Tls13AeadAlgorithm,
};
use rustls::crypto::ring;
use rustls::{ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion, SupportedCipherSuite};

#[cfg(feature = "tls12")]
use rustls::crypto::cipher::{Tls12AeadAlgorithm, UnsupportedOperationError};

const KEY: [u8; 32] = [0x5a; 32];
const IV: [u8; 12] = [0xc3; 12];
const PLAIN: &[u8] = b"an example record payload";
const SEQ: u64 = 7;

fn setup_tls13(suite: SupportedCipherSuite) -> &'static dyn Tls13AeadAlgorithm {
    suite.tls13().unwrap().aead_alg
}

#[cfg(feature = "tls12")]
fn setup_tls12(suite: SupportedCipherSuite) -> &'static dyn Tls12AeadAlgorithm {
    match suite {
        SupportedCipherSuite::Tls12(suite) => suite.aead_alg,
        SupportedCipherSuite::Tls13(_) => panic!("not a TLS 1.2 suite"),
    }
}

fn setup_message() -> OutboundPlainMessage<'static> {
    OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::TLSv1_2,
        payload: PLAIN.into(),
    }
}

fn encrypt(encrypter: &mut dyn MessageEncrypter) -> Result<Vec<u8>, Error> {
    let message = encrypter.encrypt(setup_message(), SEQ)?;
    Ok(message.payload.as_ref().to_vec())
}

fn decrypt(decrypter: &mut dyn MessageDecrypter, record: &[u8]) -> Result<Vec<u8>, Error> {
    let mut record = record.to_vec();
    let message = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut record,
    );
    let plain = decrypter.decrypt(message, SEQ)?;
    Ok(plain.payload.to_vec())
}

fn assert_tls13_interoperates(ours: SupportedCipherSuite, theirs: SupportedCipherSuite) {
    let (ours, theirs) = (setup_tls13(ours), setup_tls13(theirs));
    assert_eq!(ours.key_len(), theirs.key_len());

    for (sender, receiver) in [(ours, theirs), (theirs, ours)] {
        let mut encrypter = sender.encrypter(AeadKey::from(KEY), Iv::from(IV));
        let mut decrypter = receiver.decrypter(AeadKey::from(KEY), Iv::from(IV));
        let record = encrypt(encrypter.as_mut()).unwrap();
        assert_eq!(record.len(), encrypter.encrypted_payload_len(PLAIN.len()));
        assert_eq!(decrypt(decrypter.as_mut(), &record).unwrap(), PLAIN);
    }
}

#[cfg(feature = "tls12")]
fn assert_tls12_interoperates(ours: SupportedCipherSuite, theirs: SupportedCipherSuite) {
    let (ours, theirs) = (setup_tls12(ours), setup_tls12(theirs));
    let shape = ours.key_block_shape();
    assert_eq!(shape.enc_key_len, theirs.key_block_shape().enc_key_len);
    let (iv, explicit) = IV.split_at(shape.fixed_iv_len);

    for (sender, receiver) in [(ours, theirs), (theirs, ours)] {
        let mut encrypter = sender.encrypter(AeadKey::from(KEY), iv, explicit);
        let mut decrypter = receiver.decrypter(AeadKey::from(KEY), iv);
        let record = encrypt(encrypter.as_mut()).unwrap();
        assert_eq!(record.len(), encrypter.encrypted_payload_len(PLAIN.len()));
        assert_eq!(decrypt(decrypter.as_mut(), &record).unwrap(), PLAIN);
    }
}

#[test]
fn tls13_aes256_records_interoperate_with_ring() {
    assert_tls13_interoperates(
        rustls_rustcrypto::cipher_suite::TLS13_AES_256_GCM_SHA384,
        ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
    );
}

#[test]
fn tls13_chacha20_records_interoperate_with_ring() {
    assert_tls13_interoperates(
        rustls_rustcrypto::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    );
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_aes256_records_interoperate_with_ring() {
    assert_tls12_interoperates(
        rustls_rustcrypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    );
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_chacha20_records_interoperate_with_ring() {
    assert_tls12_interoperates(
        rustls_rustcrypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    );
}

#[test]
fn tls13_aes128_fails_with_a_256_bit_key() {
    let aead = setup_tls13(rustls_rustcrypto::cipher_suite::TLS13_AES_128_GCM_SHA256);
    assert_eq!(aead.key_len(), 16);

    let mut encrypter = aead.encrypter(AeadKey::from(KEY), Iv::from(IV));
    assert_eq!(encrypt(encrypter.as_mut()), Err(Error::EncryptError));

    let mut decrypter = aead.decrypter(AeadKey::from(KEY), Iv::from(IV));
    assert_eq!(
        decrypt(decrypter.as_mut(), &[0; 64]),
        Err(Error::DecryptError)
    );
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_aes128_fails_with_a_256_bit_key() {
    let aead =
        setup_tls12(rustls_rustcrypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    assert_eq!(aead.key_block_shape().enc_key_len, 16);
    let (iv, explicit) = IV.split_at(4);

    let mut encrypter = aead.encrypter(AeadKey::from(KEY), iv, explicit);
    assert_eq!(encrypt(encrypter.as_mut()), Err(Error::EncryptError));

    let mut decrypter = aead.decrypter(AeadKey::from(KEY), iv);
    assert_eq!(
        decrypt(decrypter.as_mut(), &[0; 64]),
        Err(Error::DecryptError)
    );
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_aes_gcm_fails_with_a_wrong_length_iv() {
    let aead =
        setup_tls12(rustls_rustcrypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    let (iv, explicit) = IV.split_at(4);

    for (iv, explicit) in [
        (&iv[..3], explicit),
        (&IV[..5], explicit),
        (iv, &explicit[..7]),
    ] {
        let mut encrypter = aead.encrypter(AeadKey::from(KEY), iv, explicit);
        assert_eq!(encrypt(encrypter.as_mut()), Err(Error::EncryptError));
        assert_eq!(
            aead.extract_keys(AeadKey::from(KEY), iv, explicit).err(),
            Some(UnsupportedOperationError)
        );
    }

    for iv in [&IV[..3], &IV[..5], &IV[..0]] {
        let mut decrypter = aead.decrypter(AeadKey::from(KEY), iv);
        assert_eq!(
            decrypt(decrypter.as_mut(), &[0; 64]),
            Err(Error::DecryptError)
        );
    }
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_chacha20_fails_with_a_wrong_length_iv() {
    let aead =
        setup_tls12(rustls_rustcrypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);

    for iv in [&IV[..11], &IV[..4], &[0; 13][..]] {
        let mut encrypter = aead.encrypter(AeadKey::from(KEY), iv, &[]);
        assert_eq!(encrypt(encrypter.as_mut()), Err(Error::EncryptError));

        let mut decrypter = aead.decrypter(AeadKey::from(KEY), iv);
        assert_eq!(
            decrypt(decrypter.as_mut(), &[0; 64]),
            Err(Error::DecryptError)
        );

        assert_eq!(
            aead.extract_keys(AeadKey::from(KEY), iv, &[]).err(),
            Some(UnsupportedOperationError)
        );
    }
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_decrypters_fail_on_records_shorter_than_the_overhead() {
    let gcm = setup_tls12(rustls_rustcrypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    let mut decrypter = gcm.decrypter(AeadKey::from(KEY), &IV[..4]);
    for len in [0, 7, 23] {
        assert_eq!(
            decrypt(decrypter.as_mut(), &vec![0; len]),
            Err(Error::DecryptError)
        );
    }

    let chacha20 =
        setup_tls12(rustls_rustcrypto::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
    let mut decrypter = chacha20.decrypter(AeadKey::from(KEY), &IV);
    for len in [0, 15] {
        assert_eq!(
            decrypt(decrypter.as_mut(), &vec![0; len]),
            Err(Error::DecryptError)
        );
    }
}

#[test]
fn tls13_extracted_secrets_carry_the_suite_aead() {
    let extract = |suite| setup_tls13(suite).extract_keys(AeadKey::from(KEY), Iv::from(IV));

    assert!(matches!(
        extract(rustls_rustcrypto::cipher_suite::TLS13_AES_128_GCM_SHA256),
        Ok(ConnectionTrafficSecrets::Aes128Gcm { .. })
    ));
    assert!(matches!(
        extract(rustls_rustcrypto::cipher_suite::TLS13_AES_256_GCM_SHA384),
        Ok(ConnectionTrafficSecrets::Aes256Gcm { .. })
    ));
    assert!(matches!(
        extract(rustls_rustcrypto::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256),
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { .. })
    ));
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_extracted_secrets_carry_the_suite_aead_and_the_full_iv() {
    let (salt, explicit) = IV.split_at(4);
    let extract = |suite| setup_tls12(suite).extract_keys(AeadKey::from(KEY), salt, explicit);

    let Ok(ConnectionTrafficSecrets::Aes128Gcm { iv, .. }) =
        extract(rustls_rustcrypto::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    else {
        panic!("not AES-128-GCM secrets");
    };
    assert_eq!(iv.as_ref(), IV);

    let Ok(ConnectionTrafficSecrets::Aes256Gcm { iv, .. }) =
        extract(rustls_rustcrypto::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
    else {
        panic!("not AES-256-GCM secrets");
    };
    assert_eq!(iv.as_ref(), IV);
}
