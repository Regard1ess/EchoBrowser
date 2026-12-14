#[path = "../../test-support/legacy_tls.rs"]
#[allow(dead_code)]
mod legacy_tls;

use smelly_connect::resource::ResourceSet;
use smelly_connect::{PacketSession, PacketSessionError};
use smelly_tls::{
    Rc4Sha1Decryptor, Rc4Sha1Encryptor, TLS_RSA_WITH_RC4_128_SHA, build_change_cipher_spec_record,
    build_finished_handshake, derive_finished_verify_data, derive_tls10_key_block,
    derive_tls10_master_secret, handshake_messages, record_payload, record_with_payload,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{Duration, timeout};

struct ServerTunnel {
    stream: TcpStream,
    incoming: Rc4Sha1Decryptor,
    outgoing: Rc4Sha1Encryptor,
}

// Same legacy TLS handshake as connect_control_plane.rs, with only loopback
// test credentials/certificates. It does not authenticate an EasyConnect account.
async fn accept_tls(listener: &TcpListener) -> ServerTunnel {
    let rsa = legacy_tls::server_private_key();
    let cert_der = legacy_tls::server_certificate_der();

    let (mut stream, _) = listener.accept().await.unwrap();
    let client_hello_record = read_record(&mut stream).await;
    let client_hello = smelly_tls::parse_client_hello(&client_hello_record).unwrap();
    let server_random = [0x22; 32];
    let server_session_id = *b"fedcba9876543210fedcba9876543210";
    let server_flight_record = legacy_tls::build_server_flight_record(
        server_random,
        server_session_id,
        &cert_der,
        TLS_RSA_WITH_RC4_128_SHA,
    );
    tokio::io::AsyncWriteExt::write_all(&mut stream, &server_flight_record)
        .await
        .unwrap();

    let client_key_exchange_record = read_record(&mut stream).await;
    let _ccs = read_record(&mut stream).await;
    let client_finished_record = read_record(&mut stream).await;
    let decrypted_premaster = legacy_tls::decrypt_client_key_exchange(
        &smelly_tls::parse_single_handshake(&client_key_exchange_record).unwrap(),
        &rsa,
    );
    let master =
        derive_tls10_master_secret(&decrypted_premaster, &client_hello.random, &server_random);
    let key_block = derive_tls10_key_block(&master, &client_hello.random, &server_random, 72);
    let client_mac: [u8; 20] = key_block[0..20].try_into().unwrap();
    let server_mac: [u8; 20] = key_block[20..40].try_into().unwrap();
    let client_key: [u8; 16] = key_block[40..56].try_into().unwrap();
    let server_key: [u8; 16] = key_block[56..72].try_into().unwrap();
    let mut transcript = Vec::new();
    transcript.extend_from_slice(handshake_messages(&client_hello_record).as_slice());
    transcript.extend_from_slice(handshake_messages(&server_flight_record).as_slice());
    let client_key_exchange_handshake =
        smelly_tls::parse_single_handshake(&client_key_exchange_record).unwrap();
    transcript.extend_from_slice(&client_key_exchange_handshake);
    let mut server_in = Rc4Sha1Decryptor::new(client_mac, client_key);
    let mut server_out = Rc4Sha1Encryptor::new(server_mac, server_key);
    let client_finished_plain = server_in
        .decrypt(22, record_payload(&client_finished_record))
        .unwrap();
    let expected_client_verify = derive_finished_verify_data(&master, true, &transcript);
    assert_eq!(
        client_finished_plain,
        build_finished_handshake(expected_client_verify)
    );
    transcript.extend_from_slice(&client_finished_plain);
    let server_verify = derive_finished_verify_data(&master, false, &transcript);
    let server_finished = build_finished_handshake(server_verify);
    let server_finished_record =
        record_with_payload(22, &server_out.encrypt(22, &server_finished).unwrap());
    tokio::io::AsyncWriteExt::write_all(&mut stream, &build_change_cipher_spec_record())
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut stream, &server_finished_record)
        .await
        .unwrap();

    ServerTunnel {
        stream,
        incoming: server_in,
        outgoing: server_out,
    }
}

async fn read_record(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await.unwrap();
    let mut body = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
    stream.read_exact(&mut body).await.unwrap();
    [header.to_vec(), body].concat()
}

async fn connect_tls(addr: std::net::SocketAddr) -> smelly_tls::TunnelConnection {
    smelly_tls::connect_easyconnect_tunnel_for_server(
        addr,
        "localhost",
        TLS_RSA_WITH_RC4_128_SHA,
        &smelly_tls::ServerCertPolicy::VerifyWithCustomRoots(vec![
            legacy_tls::root_certificate_der(),
        ]),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn tls_record_read_survives_cancelled_public_receive_and_shutdown_closes_lease() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (prefix_tx, prefix_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = oneshot::channel();
        let (roundtrip_tx, roundtrip_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut lease = accept_tls(&listener).await;
            let mut receive = accept_tls(&listener).await;
            let mut send = accept_tls(&listener).await;
            let record =
                record_with_payload(23, &receive.outgoing.encrypt(23, &[1, 2, 3]).unwrap());
            receive.stream.write_all(&record[..2]).await.unwrap();
            prefix_tx.send(()).unwrap();
            finish_rx.await.unwrap();
            receive.stream.write_all(&record[2..]).await.unwrap();
            let record = read_record(&mut send.stream).await;
            assert_eq!(
                send.incoming.decrypt(23, record_payload(&record)).unwrap(),
                vec![4, 5]
            );
            roundtrip_tx.send(()).unwrap();
            // Kept-open lease must close after explicit joined shutdown.
            assert_eq!(
                lease.stream.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        });
        let lease = connect_tls(addr).await;
        let receive = connect_tls(addr).await;
        let send = connect_tls(addr).await;
        let mut session = PacketSession::from_tunnels(
            "192.0.2.2".parse().unwrap(),
            ResourceSet::default(),
            lease,
            receive,
            send,
        );
        prefix_rx.await.unwrap();
        let mut pending = Box::pin(session.recv());
        assert!(matches!(
            std::future::poll_fn(|cx| std::task::Poll::Ready(pending.as_mut().poll(cx))).await,
            std::task::Poll::Pending
        ));
        drop(pending);
        finish_tx.send(()).unwrap();
        assert_eq!(session.recv().await.unwrap(), vec![1, 2, 3]);
        session.sender().send(vec![4, 5]).await.unwrap();
        roundtrip_rx.await.unwrap();
        session.shutdown().await.unwrap();
        session.shutdown().await.unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_peer_failure_stops_session_and_rejects_sender_clone() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (close_tx, close_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut lease = accept_tls(&listener).await;
            let receive = accept_tls(&listener).await;
            let _send = accept_tls(&listener).await;
            close_rx.await.unwrap();
            drop(receive);
            assert_eq!(
                lease.stream.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        });
        let lease = connect_tls(addr).await;
        let receive = connect_tls(addr).await;
        let send = connect_tls(addr).await;
        let mut session = PacketSession::from_tunnels(
            "192.0.2.2".parse().unwrap(),
            ResourceSet::default(),
            lease,
            receive,
            send,
        );
        let sender = session.sender();
        close_tx.send(()).unwrap();
        let error = PacketSessionError::Receive(std::io::ErrorKind::UnexpectedEof);
        assert_eq!(session.recv().await, Err(error.clone()));
        assert_eq!(sender.send(vec![1]).await, Err(error.clone()));
        assert_eq!(session.shutdown().await, Err(error));
        server.await.unwrap();
    })
    .await
    .unwrap();
}
