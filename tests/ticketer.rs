#![cfg(feature = "std")]

use std::sync::Arc;

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, Error, HandshakeKind, RootCertStore,
    ServerConfig, ServerConnection, SideData,
};
use rustls_rustcrypto::Ticketer;

#[test]
fn ticket_decrypts_to_what_was_encrypted() {
    let ticketer = Ticketer::new().unwrap();
    let ticket = ticketer.encrypt(b"hello world").unwrap();

    assert!(ticketer.enabled());
    assert_eq!(ticketer.decrypt(&ticket).unwrap(), b"hello world");
    assert_eq!(ticket.len(), 16 + 16 + 16 + 32);
}

#[test]
fn ticket_with_any_changed_byte_is_refused() {
    let ticketer = Ticketer::new().unwrap();
    let ticket = ticketer.encrypt(b"hello world").unwrap();

    for position in 0..ticket.len() {
        let mut changed = ticket.clone();
        changed[position] ^= 1;
        assert_eq!(ticketer.decrypt(&changed), None, "{position}");
    }
}

#[test]
fn ticket_of_another_ticketer_or_another_length_is_refused() {
    let (ticketer, other) = (Ticketer::new().unwrap(), Ticketer::new().unwrap());
    let ticket = ticketer.encrypt(b"hello world").unwrap();
    other.encrypt(b"hello world").unwrap();
    let mut longer = ticket.clone();
    longer.push(0);

    assert_eq!(other.decrypt(&ticket), None);
    assert_eq!(ticketer.decrypt(&ticket[..ticket.len() - 1]), None);
    assert_eq!(ticketer.decrypt(&longer), None);
    assert_eq!(ticketer.decrypt(&[]), None);
}

#[test]
fn tickets_of_one_message_differ() {
    let ticketer = Ticketer::new().unwrap();

    assert_ne!(ticketer.encrypt(b"hello"), ticketer.encrypt(b"hello"));
}

fn transfer<L: SideData, R: SideData>(
    from: &mut ConnectionCommon<L>,
    to: &mut ConnectionCommon<R>,
) -> Result<(), Error> {
    let mut tls = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut tls).unwrap();
    }
    let mut pending = tls.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending).unwrap();
        to.process_new_packets()?;
    }
    Ok(())
}

fn handshake(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> HandshakeKind {
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(client.clone(), name).unwrap();
    let mut server = ServerConnection::new(server.clone()).unwrap();
    for _ in 0..4 {
        transfer(&mut client, &mut server).unwrap();
        transfer(&mut server, &mut client).unwrap();
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    client.handshake_kind().unwrap()
}

fn setup_configs(
    version: &'static rustls::SupportedProtocolVersion,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let certificate: CertificateDer<'static> = certificate.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(rustls_rustcrypto::default_provider());

    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    server.ticketer = Ticketer::new().unwrap();
    // Without the ticketer the server would resume from this cache.
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(client), Arc::new(server))
}

#[test]
fn tls13_session_resumes_from_a_ticket() {
    let (client, server) = setup_configs(&rustls::version::TLS13);

    assert_eq!(handshake(&client, &server), HandshakeKind::Full);
    assert_eq!(handshake(&client, &server), HandshakeKind::Resumed);
}

#[cfg(feature = "tls12")]
#[test]
fn tls12_session_resumes_from_a_ticket() {
    let (client, server) = setup_configs(&rustls::version::TLS12);

    assert_eq!(handshake(&client, &server), HandshakeKind::Full);
    assert_eq!(handshake(&client, &server), HandshakeKind::Resumed);
}
