use std::io;
use std::net::SocketAddr;
#[cfg(feature = "tokio")]
use std::sync::OnceLock;

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use rc4::{Rc4, StreamCipher};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
#[cfg(feature = "tokio")]
use rustls::RootCertStore;
#[cfg(feature = "tokio")]
use rustls::client::{verify_server_cert_signed_by_trust_anchor, verify_server_name};
#[cfg(feature = "tokio")]
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha1::Sha1;
#[cfg(feature = "tokio")]
use x509_cert::Certificate;
#[cfg(feature = "tokio")]
use x509_cert::der::Decode;
#[cfg(feature = "tokio")]
use x509_cert::der::Encode;

pub const TLS11: u16 = 0x0302;
pub const TLS_RSA_WITH_RC4_128_SHA: u16 = 0x0005;
pub const TLS_RSA_WITH_AES_128_CBC_SHA: u16 = 0x002f;
pub const TLS_EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;
pub const HEARTBEAT_EXTENSION: u16 = 0x000f;
pub const EASYCONNECT_CLIENT_RANDOM: [u8; 32] = [0x41; 32];
pub const EASYCONNECT_SESSION_ID: [u8; 32] =
    *b"L3IP\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ServerCertPolicy {
    #[default]
    Verify,
    VerifyWithCustomRoots(Vec<Vec<u8>>),
    InsecureSkipVerify,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloConfig {
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub cipher_suite: u16,
    pub compression_methods: Vec<u8>,
}

impl ClientHelloConfig {
    pub fn new(random: [u8; 32], session_id: [u8; 32]) -> Self {
        Self {
            random,
            session_id,
            cipher_suite: TLS_RSA_WITH_RC4_128_SHA,
            compression_methods: vec![0],
        }
    }

    pub fn with_cipher_suite(mut self, cipher_suite: u16) -> Self {
        self.cipher_suite = cipher_suite;
        self
    }

    pub fn with_compression_methods(mut self, compression_methods: Vec<u8>) -> Self {
        self.compression_methods = compression_methods;
        self
    }
}

pub fn legacy_cipher_suite_from_hint(hint: &str) -> Option<u16> {
    match hint.trim().to_ascii_uppercase().as_str() {
        "RC4-SHA" | "TLS_RSA_WITH_RC4_128_SHA" => Some(TLS_RSA_WITH_RC4_128_SHA),
        "AES128-SHA" | "TLS_RSA_WITH_AES_128_CBC_SHA" => Some(TLS_RSA_WITH_AES_128_CBC_SHA),
        _ => None,
    }
}

pub fn easyconnect_cipher_suite_attempts(preferred: Option<u16>) -> Vec<u16> {
    let mut attempts = Vec::new();
    if let Some(cipher_suite) = preferred {
        attempts.push(cipher_suite);
    }
    for cipher_suite in [TLS_RSA_WITH_RC4_128_SHA, TLS_RSA_WITH_AES_128_CBC_SHA] {
        if !attempts.contains(&cipher_suite) {
            attempts.push(cipher_suite);
        }
    }
    attempts
}

pub fn easyconnect_client_hello(cipher_suite: u16) -> ClientHelloConfig {
    ClientHelloConfig::new(EASYCONNECT_CLIENT_RANDOM, EASYCONNECT_SESSION_ID)
        .with_cipher_suite(cipher_suite)
        .with_compression_methods(vec![1, 0])
}

#[cfg(feature = "tokio")]
fn clone_io_error(err: &io::Error) -> io::Error {
    io::Error::new(err.kind(), err.to_string())
}

#[cfg(feature = "tokio")]
fn root_store_from_der_certs<'a>(
    certs: impl IntoIterator<Item = CertificateDer<'a>>,
) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let _ = roots.add_parsable_certificates(certs);
    roots
}

#[cfg(feature = "tokio")]
fn mozilla_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

#[cfg(feature = "tokio")]
fn merge_root_store(roots: &mut RootCertStore, extra_roots: &RootCertStore) {
    roots.extend(extra_roots.roots.iter().cloned());
}

#[cfg(feature = "tokio")]
fn build_root_store_with_supplemental_native_roots<'a>(
    mut roots: RootCertStore,
    native_certs: impl IntoIterator<Item = CertificateDer<'a>>,
) -> io::Result<RootCertStore> {
    let native_roots = root_store_from_der_certs(native_certs);
    merge_root_store(&mut roots, &native_roots);
    if roots.is_empty() {
        return Err(io::Error::other("no trusted root certificates available"));
    }
    Ok(roots)
}

#[cfg(feature = "tokio")]
fn default_root_store() -> io::Result<RootCertStore> {
    static ROOTS: OnceLock<io::Result<RootCertStore>> = OnceLock::new();
    match ROOTS.get_or_init(|| {
        build_root_store_with_supplemental_native_roots(
            mozilla_root_store(),
            rustls_native_certs::load_native_certs().certs,
        )
    }) {
        Ok(roots) => Ok(roots.clone()),
        Err(err) => Err(clone_io_error(err)),
    }
}

#[cfg(feature = "tokio")]
fn root_store_for_policy(policy: &ServerCertPolicy) -> io::Result<Option<RootCertStore>> {
    match policy {
        ServerCertPolicy::Verify => default_root_store().map(Some),
        ServerCertPolicy::VerifyWithCustomRoots(custom_roots) => {
            let mut roots = RootCertStore::empty();
            let (added, _) = roots
                .add_parsable_certificates(custom_roots.iter().cloned().map(CertificateDer::from));
            if added == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "custom root store is empty or invalid",
                ));
            }
            Ok(Some(roots))
        }
        ServerCertPolicy::InsecureSkipVerify => Ok(None),
    }
}

#[cfg(feature = "tokio")]
async fn verify_server_certificate_chain(
    addr: SocketAddr,
    certificate_chain: &[Vec<u8>],
    server_name: &str,
    policy: &ServerCertPolicy,
) -> io::Result<()> {
    let roots = root_store_for_policy(policy)?;
    let original_error = match verify_server_certificate_chain_with_roots(
        certificate_chain,
        server_name,
        roots.as_ref(),
    ) {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };
    if !matches!(
        original_error
            .get_ref()
            .and_then(|err| err.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    ) {
        return Err(original_error);
    }

    let Some(roots) = roots.as_ref() else {
        return Err(original_error);
    };
    let result = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid server name"))?;
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        let stream = tokio::net::TcpStream::connect(addr).await?;
        let stream = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect(name, stream)
            .await?;
        let peer_certs = stream.get_ref().1.peer_certificates().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing peer certificates")
        })?;
        let intermediates = supplemental_intermediates(certificate_chain, peer_certs)?;
        let mut augmented_chain = certificate_chain.to_vec();
        augmented_chain.extend(intermediates);
        verify_server_certificate_chain_with_roots(&augmented_chain, server_name, Some(roots))
    })
    .await;
    match result {
        Ok(Ok(())) => Ok(()),
        _ => Err(original_error),
    }
}

#[cfg(feature = "tokio")]
fn supplemental_intermediates(
    original_chain: &[Vec<u8>],
    peer_certs: &[CertificateDer<'_>],
) -> io::Result<Vec<Vec<u8>>> {
    const MAX_CERTIFICATES: usize = 9;
    const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
    const MAX_CHAIN_BYTES: usize = 256 * 1024;

    if peer_certs.len() < 2
        || peer_certs.len() > MAX_CERTIFICATES
        || original_chain.first().map(Vec::as_slice) != peer_certs.first().map(|cert| cert.as_ref())
        || peer_certs
            .iter()
            .any(|cert| cert.len() > MAX_CERTIFICATE_BYTES)
        || peer_certs.iter().map(|cert| cert.len()).sum::<usize>() > MAX_CHAIN_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid supplemental certificate chain",
        ));
    }
    Ok(peer_certs[1..].iter().map(|cert| cert.to_vec()).collect())
}

#[cfg(feature = "tokio")]
fn verify_server_certificate_chain_with_roots(
    certificate_chain: &[Vec<u8>],
    server_name: &str,
    roots: Option<&RootCertStore>,
) -> io::Result<()> {
    let Some(roots) = roots else {
        return Ok(());
    };
    let leaf = certificate_chain
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing server certificate"))?;
    let leaf = CertificateDer::from(leaf.clone());
    let intermediates = certificate_chain[1..]
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect::<Vec<_>>();
    let parsed = rustls::server::ParsedCertificate::try_from(&leaf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let server_name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid server name"))?;
    let supported_algs = rustls::crypto::ring::default_provider()
        .signature_verification_algorithms
        .all;
    verify_server_cert_signed_by_trust_anchor(
        &parsed,
        roots,
        &intermediates,
        UnixTime::now(),
        supported_algs,
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    verify_server_name(&parsed, &server_name)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub fn build_client_hello_record(config: &ClientHelloConfig) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&TLS11.to_be_bytes());
    body.extend_from_slice(&config.random);
    body.push(config.session_id.len() as u8);
    body.extend_from_slice(&config.session_id);

    let cipher_suites = [config.cipher_suite, TLS_EMPTY_RENEGOTIATION_INFO_SCSV];
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for suite in cipher_suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }

    body.push(config.compression_methods.len() as u8);
    body.extend_from_slice(&config.compression_methods);

    let mut extensions = Vec::with_capacity(8);
    extensions.extend_from_slice(&HEARTBEAT_EXTENSION.to_be_bytes());
    extensions.extend_from_slice(&1_u16.to_be_bytes());
    extensions.push(1);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(body.len() + 4);
    handshake.push(1);
    let body_len = body.len() as u32;
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.push(22);
    record.extend_from_slice(&TLS11.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[cfg(feature = "tokio")]
pub async fn connect_hello_probe(addr: SocketAddr, config: &ClientHelloConfig) -> io::Result<()> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let record = build_client_hello_record(config);
    tokio::io::AsyncWriteExt::write_all(&mut stream, &record).await
}

#[cfg(feature = "tokio")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHelloResult {
    pub server_session_id: [u8; 32],
    pub derived_token: [u8; 48],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub extension_ids: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedServerHello {
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub cipher_suite: u16,
    pub compression_method: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFlight {
    pub server_hello: ParsedServerHello,
    pub certificate_chain: Vec<Vec<u8>>,
    pub server_hello_done: bool,
    pub handshake_types: Vec<u8>,
}

#[cfg(feature = "tokio")]
pub struct TunnelConnection {
    stream: tokio::net::TcpStream,
    encryptor: Rc4Sha1Encryptor,
    decryptor: Rc4Sha1Decryptor,
    pub server_hello: ParsedServerHello,
    pub master_secret: [u8; 48],
}

#[cfg(feature = "tokio")]
fn configure_tunnel_tcp_socket(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(20))
        .with_interval(std::time::Duration::from_secs(10));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
}

/// 证书验证需要 Tokio runtime 启用 time driver（`enable_time` 或 `enable_all`）。
/// 未启用时，证书补链会触发 panic。
#[cfg(feature = "tokio")]
pub async fn connect_and_read_server_hello_for_server(
    addr: SocketAddr,
    config: &ClientHelloConfig,
    server_name: &str,
    twfid: &str,
    policy: &ServerCertPolicy,
) -> io::Result<ServerHelloResult> {
    use tokio::io::AsyncWriteExt;

    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    configure_tunnel_tcp_socket(&stream);
    let hello = build_client_hello_record(config);
    stream.write_all(&hello).await?;

    let (_flight_record, server_flight) = read_server_flight(&mut stream).await?;
    validate_server_hello(&server_flight.server_hello, config)?;
    verify_server_certificate_chain(addr, &server_flight.certificate_chain, server_name, policy)
        .await?;
    let server_session_id = server_flight.server_hello.session_id;
    let derived_token = derive_easyconnect_token(&server_session_id, twfid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid token shape"))?;

    Ok(ServerHelloResult {
        server_session_id,
        derived_token,
    })
}

/// 证书验证需要 Tokio runtime 启用 time driver（`enable_time` 或 `enable_all`）。
/// 未启用时，证书补链会触发 panic。
#[cfg(feature = "tokio")]
pub async fn bootstrap_easyconnect_token_for_server(
    addr: SocketAddr,
    server_name: &str,
    twfid: &str,
    policy: &ServerCertPolicy,
) -> io::Result<[u8; 48]> {
    let mut last_err = None;
    for cipher_suite in easyconnect_cipher_suite_attempts(None) {
        match connect_and_read_server_hello_for_server(
            addr,
            &easyconnect_client_hello(cipher_suite),
            server_name,
            twfid,
            policy,
        )
        .await
        {
            Ok(result) => return Ok(result.derived_token),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("legacy token bootstrap failed")))
}

#[cfg(feature = "tokio")]
pub async fn connect_and_read_server_flight(
    addr: SocketAddr,
    config: &ClientHelloConfig,
) -> io::Result<ServerFlight> {
    use tokio::io::AsyncWriteExt;

    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let hello = build_client_hello_record(config);
    stream.write_all(&hello).await?;

    let (_, flight) = read_server_flight(&mut stream).await?;
    Ok(flight)
}

/// 证书验证需要 Tokio runtime 启用 time driver（`enable_time` 或 `enable_all`）。
/// 未启用时，证书补链会触发 panic。
#[cfg(feature = "tokio")]
pub async fn connect_tunnel_for_server(
    addr: SocketAddr,
    config: &ClientHelloConfig,
    server_name: &str,
    policy: &ServerCertPolicy,
) -> io::Result<TunnelConnection> {
    use tokio::io::AsyncWriteExt;

    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    configure_tunnel_tcp_socket(&stream);
    let client_hello_record = build_client_hello_record(config);
    stream.write_all(&client_hello_record).await?;

    let (server_flight_record, server_flight) = read_server_flight(&mut stream).await?;
    validate_server_hello(&server_flight.server_hello, config)?;
    let cert = server_flight.certificate_chain.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "missing server certificate; types={:?} cipher=0x{:04x} done={}",
                server_flight.handshake_types,
                server_flight.server_hello.cipher_suite,
                server_flight.server_hello_done
            ),
        )
    })?;
    verify_server_certificate_chain(addr, &server_flight.certificate_chain, server_name, policy)
        .await?;
    let public_key_der = server_public_key_der(cert)?;

    use rsa::rand_core::RngCore;
    let mut random_tail = [0_u8; 46];
    rsa::rand_core::OsRng
        .try_fill_bytes(&mut random_tail)
        .map_err(|err| io::Error::other(format!("failed to generate premaster secret: {err}")))?;
    let premaster = build_premaster_secret(random_tail);
    let client_key_exchange = build_client_key_exchange(&public_key_der, &premaster)?;
    let client_key_exchange_record = record_with_payload(22, &client_key_exchange);
    stream.write_all(&client_key_exchange_record).await?;
    stream.write_all(&build_change_cipher_spec_record()).await?;

    let master_secret = derive_tls10_master_secret(
        &premaster,
        &config.random,
        &server_flight.server_hello.random,
    );
    let key_block = derive_tls10_key_block(
        &master_secret,
        &config.random,
        &server_flight.server_hello.random,
        72,
    );
    let client_mac: [u8; 20] = key_block[0..20]
        .try_into()
        .expect("key_block too short for client_mac");
    let server_mac: [u8; 20] = key_block[20..40]
        .try_into()
        .expect("key_block too short for server_mac");
    let client_key: [u8; 16] = key_block[40..56]
        .try_into()
        .expect("key_block too short for client_key");
    let server_key: [u8; 16] = key_block[56..72]
        .try_into()
        .expect("key_block too short for server_key");

    let mut transcript = Vec::new();
    transcript.extend_from_slice(&handshake_messages(&client_hello_record));
    transcript.extend_from_slice(&handshake_messages(&server_flight_record));
    transcript.extend_from_slice(&client_key_exchange);
    let client_verify = derive_finished_verify_data(&master_secret, true, &transcript);
    let client_finished = build_finished_handshake(client_verify);
    let mut encryptor = Rc4Sha1Encryptor::new(client_mac, client_key);
    let client_finished_record = record_with_payload(22, &encryptor.encrypt(22, &client_finished)?);
    stream.write_all(&client_finished_record).await?;

    let server_ccs = read_record(&mut stream).await?;
    if server_ccs != build_change_cipher_spec_record() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid server ccs: {}", hex::encode(server_ccs)),
        ));
    }

    transcript.extend_from_slice(&client_finished);
    let mut decryptor = Rc4Sha1Decryptor::new(server_mac, server_key);
    let mut server_finished_plain = Vec::new();
    while server_finished_plain.len() < 16 {
        let record = read_record(&mut stream).await?;
        if record[0] != 22 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected server finished",
            ));
        }
        let fragment = decryptor.decrypt(22, record_payload(&record))?;
        if fragment.is_empty() || server_finished_plain.len() + fragment.len() > 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid server finished length",
            ));
        }
        server_finished_plain.extend_from_slice(&fragment);
    }
    let server_verify = derive_finished_verify_data(&master_secret, false, &transcript);
    if server_finished_plain != build_finished_handshake(server_verify) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid server finished",
        ));
    }

    Ok(TunnelConnection {
        stream,
        encryptor,
        decryptor,
        server_hello: server_flight.server_hello,
        master_secret,
    })
}

/// 证书验证需要 Tokio runtime 启用 time driver（`enable_time` 或 `enable_all`）。
/// 未启用时，证书补链会触发 panic。
#[cfg(feature = "tokio")]
pub async fn connect_easyconnect_tunnel_for_server(
    addr: SocketAddr,
    server_name: &str,
    cipher_suite: u16,
    policy: &ServerCertPolicy,
) -> io::Result<TunnelConnection> {
    let hello = easyconnect_client_hello(cipher_suite).with_compression_methods(vec![0]);
    connect_tunnel_for_server(addr, &hello, server_name, policy).await
}

#[cfg(feature = "tokio")]
impl TunnelConnection {
    pub async fn send_application_data(&mut self, plaintext: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;

        let payload = self.encryptor.encrypt(23, plaintext)?;
        let record = record_with_payload(23, &payload);
        self.stream.write_all(&record).await
    }

    pub async fn read_application_data(&mut self) -> io::Result<Vec<u8>> {
        let record = read_record(&mut self.stream).await?;
        if record.first().copied() != Some(23) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unexpected record type {}",
                    record.first().copied().unwrap_or_default()
                ),
            ));
        }
        self.decryptor.decrypt(23, record_payload(&record))
    }
}

#[cfg(feature = "tokio")]
async fn read_record(stream: &mut tokio::net::TcpStream) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut header = [0_u8; 5];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 16_384 + 2_048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS record",
        ));
    }
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body).await?;
    Ok([header.to_vec(), body].concat())
}

#[cfg(feature = "tokio")]
async fn read_server_flight(
    stream: &mut tokio::net::TcpStream,
) -> io::Result<(Vec<u8>, ServerFlight)> {
    let mut combined = Vec::new();
    for _ in 0..64 {
        let record = read_record(stream).await?;
        let content_type = record[0];
        if content_type != 22 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected record type {content_type}"),
            ));
        }
        if record.len() == 5 || combined.len() + record.len() > 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid server flight size",
            ));
        }
        combined.extend_from_slice(&record);

        if let Some(flight) = parse_server_flight_records(&combined)
            && !flight.certificate_chain.is_empty()
            && flight.server_hello_done
        {
            return Ok((combined, flight));
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "incomplete server flight",
    ))
}

#[cfg(feature = "tokio")]
fn validate_server_hello(hello: &ParsedServerHello, config: &ClientHelloConfig) -> io::Result<()> {
    if hello.cipher_suite != config.cipher_suite
        || !config
            .compression_methods
            .contains(&hello.compression_method)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "server selected an unoffered cipher suite or compression method",
        ));
    }
    Ok(())
}

#[cfg(feature = "tokio")]
fn parse_server_flight_records(records: &[u8]) -> Option<ServerFlight> {
    let payload = handshake_messages(records);
    let mut server_hello = None;
    let mut certificate_chain = Vec::new();
    let mut server_hello_done = false;
    let mut handshake_types = Vec::new();
    let mut hs = 0;
    while hs < payload.len() {
        let header = payload.get(hs..hs + 4)?;
        let handshake_type = header[0];
        let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
        hs += 4;
        let body = payload.get(hs..hs + length)?;
        hs += length;
        handshake_types.push(handshake_type);

        match handshake_type {
            2 if server_hello.is_none() && handshake_types.len() == 1 => {
                server_hello = Some(parse_server_hello_body(body)?);
            }
            11 if server_hello.is_some() && certificate_chain.is_empty() && !server_hello_done => {
                certificate_chain = parse_certificate_body(body)?;
            }
            14 if !certificate_chain.is_empty() && !server_hello_done && body.is_empty() => {
                server_hello_done = true;
            }
            2 | 11 | 14 => return None,
            _ if !server_hello_done => {}
            _ => return None,
        }
    }

    Some(ServerFlight {
        server_hello: server_hello?,
        certificate_chain,
        server_hello_done,
        handshake_types,
    })
}

pub fn parse_client_hello(record: &[u8]) -> Option<ParsedClientHello> {
    if record.len() < 9 || record[0] != 22 || record[5] != 1 {
        return None;
    }

    let mut idx = 9;
    let _legacy_version = u16::from_be_bytes([record[idx], record[idx + 1]]);
    idx += 2;
    let mut random = [0_u8; 32];
    random.copy_from_slice(record.get(idx..idx + 32)?);
    idx += 32;

    let session_id_len = *record.get(idx)? as usize;
    idx += 1;
    let mut session_id = [0_u8; 32];
    session_id.copy_from_slice(record.get(idx..idx + session_id_len)?);
    idx += session_id_len;

    let cipher_len = u16::from_be_bytes([record[idx], record[idx + 1]]) as usize;
    idx += 2;
    let cipher_suites = record
        .get(idx..idx + cipher_len)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_be_bytes(*chunk))
        .collect::<Vec<_>>();
    idx += cipher_len;

    let comp_len = *record.get(idx)? as usize;
    idx += 1;
    let compression_methods = record.get(idx..idx + comp_len)?.to_vec();
    idx += comp_len;

    let ext_len = u16::from_be_bytes([record[idx], record[idx + 1]]) as usize;
    idx += 2;
    let end = idx + ext_len;
    let mut extension_ids = Vec::new();
    while idx + 4 <= end {
        let ext_type = u16::from_be_bytes([record[idx], record[idx + 1]]);
        let ext_size = u16::from_be_bytes([record[idx + 2], record[idx + 3]]) as usize;
        extension_ids.push(ext_type);
        idx += 4 + ext_size;
    }

    Some(ParsedClientHello {
        random,
        session_id,
        cipher_suites,
        compression_methods,
        extension_ids,
    })
}

pub fn parse_single_handshake(record: &[u8]) -> Option<Vec<u8>> {
    if record.len() < 9 || record[0] != 22 {
        return None;
    }
    Some(record[5..].to_vec())
}

pub fn handshake_payload(record: &[u8]) -> &[u8] {
    &record[5..]
}

pub fn handshake_messages(records: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = 0;
    while idx + 5 <= records.len() {
        let content_type = records[idx];
        let len = u16::from_be_bytes([records[idx + 3], records[idx + 4]]) as usize;
        let start = idx + 5;
        let end = start + len;
        if end > records.len() {
            break;
        }
        if content_type == 22 {
            out.extend_from_slice(&records[start..end]);
        }
        idx = end;
    }
    out
}

pub fn record_payload(record: &[u8]) -> &[u8] {
    &record[5..]
}

pub fn record_with_payload(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(payload.len() + 5);
    record.push(content_type);
    record.extend_from_slice(&TLS11.to_be_bytes());
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

pub fn parse_server_flight(record: &[u8]) -> Option<ServerFlight> {
    if record.len() < 9 || record[0] != 22 {
        return None;
    }

    let mut idx = 5;
    let mut server_hello = None;
    let mut certificate_chain = Vec::new();
    let mut server_hello_done = false;
    let mut handshake_types = Vec::new();

    while idx + 4 <= record.len() {
        let handshake_type = record[idx];
        let length =
            u32::from_be_bytes([0, record[idx + 1], record[idx + 2], record[idx + 3]]) as usize;
        idx += 4;
        let body = record.get(idx..idx + length)?;
        idx += length;
        handshake_types.push(handshake_type);

        match handshake_type {
            2 => {
                server_hello = Some(parse_server_hello_body(body)?);
            }
            11 => {
                certificate_chain = parse_certificate_body(body)?;
            }
            14 => {
                if !body.is_empty() {
                    return None;
                }
                server_hello_done = true;
            }
            _ => {}
        }
    }

    Some(ServerFlight {
        server_hello: server_hello?,
        certificate_chain,
        server_hello_done,
        handshake_types,
    })
}

pub fn handshake_types(record: &[u8]) -> Vec<u8> {
    if record.len() < 9 || record[0] != 22 {
        return Vec::new();
    }

    let mut idx = 5;
    let mut out = Vec::new();
    while idx + 4 <= record.len() {
        let handshake_type = record[idx];
        let length =
            u32::from_be_bytes([0, record[idx + 1], record[idx + 2], record[idx + 3]]) as usize;
        out.push(handshake_type);
        idx += 4 + length;
        if idx > record.len() {
            break;
        }
    }
    out
}

fn parse_server_hello_body(body: &[u8]) -> Option<ParsedServerHello> {
    let mut idx = 0;
    idx += 2;
    let mut random = [0_u8; 32];
    random.copy_from_slice(body.get(idx..idx + 32)?);
    idx += 32;
    let sid_len = *body.get(idx)? as usize;
    idx += 1;
    if sid_len != 32 {
        return None;
    }
    let mut session_id = [0_u8; 32];
    session_id.copy_from_slice(body.get(idx..idx + sid_len)?);
    idx += sid_len;
    let cipher_suite = u16::from_be_bytes([*body.get(idx)?, *body.get(idx + 1)?]);
    idx += 2;
    let compression_method = *body.get(idx)?;

    Some(ParsedServerHello {
        random,
        session_id,
        cipher_suite,
        compression_method,
    })
}

fn parse_certificate_body(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    if body.len() < 3 {
        return None;
    }
    let total_len = u32::from_be_bytes([0, body[0], body[1], body[2]]) as usize;
    let mut idx = 3;
    let end = idx + total_len;
    if end != body.len() {
        return None;
    }
    let mut certs = Vec::new();
    while idx < end {
        let header = body.get(idx..idx + 3)?;
        let cert_len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        idx += 3;
        if cert_len == 0 {
            return None;
        }
        certs.push(body.get(idx..idx + cert_len)?.to_vec());
        idx += cert_len;
    }
    Some(certs)
}

#[cfg(feature = "tokio")]
fn server_public_key_der(cert_der: &[u8]) -> io::Result<Vec<u8>> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

pub fn derive_easyconnect_token(session_id: &[u8; 32], twfid: &str) -> Option<[u8; 48]> {
    let session_hex = hex::encode(session_id);
    let token = format!("{}\0{twfid}", &session_hex[..31]);
    let bytes = token.as_bytes();
    if bytes.len() != 48 {
        return None;
    }
    let mut out = [0_u8; 48];
    out.copy_from_slice(bytes);
    Some(out)
}

pub fn build_premaster_secret(random_tail: [u8; 46]) -> [u8; 48] {
    let mut premaster = [0_u8; 48];
    premaster[..2].copy_from_slice(&TLS11.to_be_bytes());
    premaster[2..].copy_from_slice(&random_tail);
    premaster
}

pub fn encrypt_premaster_secret(
    public_key_der: &[u8],
    premaster: &[u8; 48],
) -> io::Result<Vec<u8>> {
    let public_key = RsaPublicKey::from_public_key_der(public_key_der)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let mut rng = rsa::rand_core::OsRng;
    public_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, premaster)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

pub fn build_client_key_exchange(
    public_key_der: &[u8],
    premaster: &[u8; 48],
) -> io::Result<Vec<u8>> {
    let encrypted = encrypt_premaster_secret(public_key_der, premaster)?;

    let mut body = Vec::with_capacity(encrypted.len() + 2);
    body.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
    body.extend_from_slice(&encrypted);

    let mut handshake = Vec::with_capacity(body.len() + 4);
    handshake.push(16);
    let body_len = body.len() as u32;
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);
    Ok(handshake)
}

pub fn derive_tls10_master_secret(
    premaster: &[u8; 48],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> [u8; 48] {
    let seed = [client_random.as_slice(), server_random.as_slice()].concat();
    let bytes = tls10_prf(premaster, b"master secret", &seed, 48);
    let mut out = [0_u8; 48];
    out.copy_from_slice(&bytes);
    out
}

pub fn derive_tls10_key_block(
    master_secret: &[u8; 48],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    len: usize,
) -> Vec<u8> {
    let seed = [server_random.as_slice(), client_random.as_slice()].concat();
    tls10_prf(master_secret, b"key expansion", &seed, len)
}

pub fn encrypt_rc4_sha1_record(
    content_type: u8,
    sequence_number: u64,
    mac_key: &[u8; 20],
    enc_key: &[u8; 16],
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let mac = tls10_record_mac(mac_key, sequence_number, content_type, plaintext)?;
    let mut payload = Vec::with_capacity(plaintext.len() + mac.len());
    payload.extend_from_slice(plaintext);
    payload.extend_from_slice(&mac);
    apply_rc4(enc_key, &mut payload)?;
    Ok(payload)
}

pub fn decrypt_rc4_sha1_record(
    content_type: u8,
    sequence_number: u64,
    mac_key: &[u8; 20],
    enc_key: &[u8; 16],
    ciphertext: &[u8],
) -> io::Result<Vec<u8>> {
    if ciphertext.len() < 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record too short",
        ));
    }

    let mut payload = ciphertext.to_vec();
    apply_rc4(enc_key, &mut payload)?;
    let split = payload.len() - 20;
    let plaintext = payload[..split].to_vec();
    let received_mac = &payload[split..];
    let expected_mac = tls10_record_mac(mac_key, sequence_number, content_type, &plaintext)?;
    if received_mac != expected_mac.as_slice() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record mac"));
    }
    Ok(plaintext)
}

pub struct Rc4Sha1Encryptor {
    sequence_number: u64,
    mac_key: [u8; 20],
    cipher: Rc4,
}

impl Rc4Sha1Encryptor {
    pub fn new(mac_key: [u8; 20], enc_key: [u8; 16]) -> Self {
        let cipher = Rc4::new_from_slice(&enc_key).expect("RC4 cipher init failed");
        Self {
            sequence_number: 0,
            mac_key,
            cipher,
        }
    }

    pub fn encrypt(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mac = tls10_record_mac(&self.mac_key, self.sequence_number, content_type, plaintext)?;
        let mut payload = Vec::with_capacity(plaintext.len() + mac.len());
        payload.extend_from_slice(plaintext);
        payload.extend_from_slice(&mac);
        self.cipher.apply_keystream(&mut payload);
        self.sequence_number += 1;
        Ok(payload)
    }
}

pub struct Rc4Sha1Decryptor {
    sequence_number: u64,
    mac_key: [u8; 20],
    cipher: Rc4,
}

impl Rc4Sha1Decryptor {
    pub fn new(mac_key: [u8; 20], enc_key: [u8; 16]) -> Self {
        let cipher = Rc4::new_from_slice(&enc_key).expect("RC4 cipher init failed");
        Self {
            sequence_number: 0,
            mac_key,
            cipher,
        }
    }

    pub fn decrypt(&mut self, content_type: u8, ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        if ciphertext.len() < 20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "record too short",
            ));
        }
        let mut payload = ciphertext.to_vec();
        self.cipher.apply_keystream(&mut payload);
        let split = payload.len() - 20;
        let plaintext = payload[..split].to_vec();
        let received_mac = &payload[split..];
        let expected_mac = tls10_record_mac(
            &self.mac_key,
            self.sequence_number,
            content_type,
            &plaintext,
        )?;
        if received_mac != expected_mac.as_slice() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record mac"));
        }
        self.sequence_number += 1;
        Ok(plaintext)
    }
}

pub fn derive_finished_verify_data(
    master_secret: &[u8; 48],
    client: bool,
    handshake_transcript: &[u8],
) -> [u8; 12] {
    let handshake_hash = md5_sha1(handshake_transcript);
    let label = if client {
        b"client finished".as_slice()
    } else {
        b"server finished".as_slice()
    };
    let bytes = tls10_prf(master_secret, label, &handshake_hash, 12);
    let mut out = [0_u8; 12];
    out.copy_from_slice(&bytes);
    out
}

pub fn build_finished_handshake(verify_data: [u8; 12]) -> Vec<u8> {
    let mut out = vec![20, 0, 0, 12];
    out.extend_from_slice(&verify_data);
    out
}

pub fn build_change_cipher_spec_record() -> Vec<u8> {
    vec![20, 0x03, 0x02, 0x00, 0x01, 0x01]
}

fn tls10_prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let full_seed = [label, seed].concat();
    let left = &secret[..secret.len().div_ceil(2)];
    let right = &secret[secret.len() / 2..];

    let md5_bytes = p_hash::<Hmac<Md5>>(left, &full_seed, len);
    let sha1_bytes = p_hash::<Hmac<Sha1>>(right, &full_seed, len);

    md5_bytes
        .iter()
        .zip(sha1_bytes.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

fn md5_sha1(data: &[u8]) -> Vec<u8> {
    use md5::Digest as _;

    let md5 = Md5::digest(data);
    let sha1 = Sha1::digest(data);
    [md5.as_slice(), sha1.as_slice()].concat()
}

fn p_hash<M>(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8>
where
    M: hmac::digest::KeyInit + hmac::Mac + Clone,
{
    let mut out = Vec::with_capacity(len);
    let mut a = hmac_once::<M>(secret, seed);
    while out.len() < len {
        let mut block_seed = Vec::with_capacity(a.len() + seed.len());
        block_seed.extend_from_slice(&a);
        block_seed.extend_from_slice(seed);
        out.extend_from_slice(&hmac_once::<M>(secret, &block_seed));
        a = hmac_once::<M>(secret, &a);
    }
    out.truncate(len);
    out
}

fn hmac_once<M>(secret: &[u8], data: &[u8]) -> Vec<u8>
where
    M: hmac::digest::KeyInit + hmac::Mac,
{
    let mut mac =
        <M as hmac::digest::KeyInit>::new_from_slice(secret).expect("HMAC key init failed");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn tls10_record_mac(
    mac_key: &[u8; 20],
    sequence_number: u64,
    content_type: u8,
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(mac_key)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    mac.update(&sequence_number.to_be_bytes());
    mac.update(&[content_type]);
    mac.update(&TLS11.to_be_bytes());
    mac.update(&(plaintext.len() as u16).to_be_bytes());
    mac.update(plaintext);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn apply_rc4(key: &[u8; 16], payload: &mut [u8]) -> io::Result<()> {
    let mut cipher = Rc4::new_from_slice(key)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    cipher.apply_keystream(payload);
    Ok(())
}

#[cfg(all(test, feature = "tokio"))]
#[path = "../../test-support/legacy_tls.rs"]
#[allow(dead_code)]
mod legacy_tls;

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use rustls::pki_types::CertificateDer;

    use super::{
        build_root_store_with_supplemental_native_roots, root_store_from_der_certs,
        supplemental_intermediates, verify_server_certificate_chain,
        verify_server_certificate_chain_with_roots,
    };

    #[tokio::test]
    async fn unknown_issuer_attempts_modern_handshake_and_preserves_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let chain = vec![super::legacy_tls::server_certificate_der()];
        let policy = super::ServerCertPolicy::VerifyWithCustomRoots(vec![
            super::legacy_tls::alternate_root_certificate_der(),
        ]);
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0_u8; 5];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut header)
                .await
                .unwrap();
            assert_eq!(header[0], 22);
        };
        let client = verify_server_certificate_chain(addr, &chain, "localhost", &policy);
        let (_, result) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        let err = result.unwrap_err();
        assert!(matches!(
            err.get_ref()
                .and_then(|err| err.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));
    }

    #[tokio::test]
    async fn name_mismatch_and_insecure_policy_do_not_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let chain = vec![super::legacy_tls::server_certificate_der()];
        let policy = super::ServerCertPolicy::VerifyWithCustomRoots(vec![
            super::legacy_tls::root_certificate_der(),
        ]);
        assert!(
            verify_server_certificate_chain(addr, &chain, "wrong.example", &policy)
                .await
                .is_err()
        );
        verify_server_certificate_chain(
            addr,
            &[],
            "localhost",
            &super::ServerCertPolicy::InsecureSkipVerify,
        )
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[test]
    fn supplemental_chain_requires_matching_leaf_and_bounded_certificates() {
        let original = vec![vec![1, 2]];
        let peer = vec![
            CertificateDer::from(vec![1, 2]),
            CertificateDer::from(vec![3]),
        ];
        assert_eq!(
            supplemental_intermediates(&original, &peer).unwrap(),
            vec![vec![3]]
        );
        assert!(supplemental_intermediates(&[vec![9]], &peer).is_err());
        assert!(supplemental_intermediates(&original, &peer[..1]).is_err());

        let mut too_many = peer.clone();
        too_many.extend((0..8).map(|_| CertificateDer::from(vec![4])));
        assert!(supplemental_intermediates(&original, &too_many).is_err());
        let oversized = vec![
            CertificateDer::from(vec![1, 2]),
            CertificateDer::from(vec![0; 64 * 1024 + 1]),
        ];
        assert!(supplemental_intermediates(&original, &oversized).is_err());
        let too_large = std::iter::once(CertificateDer::from(vec![1, 2]))
            .chain((0..4).map(|_| CertificateDer::from(vec![0; 64 * 1024])))
            .collect::<Vec<_>>();
        assert!(supplemental_intermediates(&original, &too_large).is_err());
    }

    #[test]
    fn default_root_store_supplements_non_empty_incomplete_native_roots() {
        let native_roots = root_store_from_der_certs(
            [super::legacy_tls::alternate_root_certificate_der()]
                .into_iter()
                .map(CertificateDer::from),
        );
        assert!(!native_roots.is_empty());

        let mozilla_roots = root_store_from_der_certs(
            [super::legacy_tls::root_certificate_der()]
                .into_iter()
                .map(CertificateDer::from),
        );
        assert!(!mozilla_roots.is_empty());

        let certificate_chain = vec![super::legacy_tls::server_certificate_der()];
        let err = verify_server_certificate_chain_with_roots(
            &certificate_chain,
            "localhost",
            Some(&native_roots),
        )
        .unwrap_err();
        assert!(matches!(
            err.get_ref()
                .and_then(|err| err.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));

        let merged_roots = build_root_store_with_supplemental_native_roots(
            mozilla_roots,
            [super::legacy_tls::alternate_root_certificate_der()]
                .into_iter()
                .map(CertificateDer::from),
        )
        .unwrap();
        verify_server_certificate_chain_with_roots(
            &certificate_chain,
            "localhost",
            Some(&merged_roots),
        )
        .unwrap();
    }
}
