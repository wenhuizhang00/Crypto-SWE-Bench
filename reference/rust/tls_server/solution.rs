//! HTTPS listener (reference solution).
//!
//! TLS 1.2+ only; TLS 1.2 limited to ECDHE with AEAD ciphers (TLS 1.3 suites are always AEAD). Client
//! certificates are required when a client CA is configured.
//!
//! Configuration (environment variables):
//!   CLIENT_CA_PATH: (mTLS deployments) CA that issues client certificates
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::ring::{cipher_suite, default_provider};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    rustls_pemfile::certs(&mut &read_file(path)?[..]).collect::<Result<_, _>>().map_err(|e| format!("{path}: {e}"))
}

fn server_config(cert_path: &str, key_path: &str) -> Result<ServerConfig, String> {
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        ..default_provider()
    });
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?;
    let builder = match std::env::var("CLIENT_CA_PATH") {
        Ok(client_ca) if !client_ca.is_empty() => {
            let mut roots = RootCertStore::empty();
            for cert in pem_certs(&client_ca)? {
                roots.add(cert).map_err(|e| format!("{client_ca}: {e}"))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| e.to_string())?;
            builder.with_client_cert_verifier(verifier)
        }
        _ => builder.with_no_client_auth(),
    };
    let key = rustls_pemfile::private_key(&mut &read_file(key_path)?[..])
        .map_err(|e| format!("{key_path}: {e}"))?
        .ok_or_else(|| format!("{key_path}: no private key"))?;
    builder.with_single_cert(pem_certs(cert_path)?, key).map_err(|e| e.to_string())
}

fn handle(config: Arc<ServerConfig>, tcp: TcpStream) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut tls = StreamOwned::new(ServerConnection::new(config).map_err(std::io::Error::other)?, tcp);
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls.read(&mut buf)?;
        if n == 0 || request.len() > 16384 {
            return Ok(());
        }
        request.extend_from_slice(&buf[..n]);
    }
    let line = String::from_utf8_lossy(request.split(|&b| b == b'\r').next().unwrap_or_default()).into_owned();
    let mut parts = line.split(' ');
    let (status, body) = match (parts.next(), parts.next()) {
        (Some("GET"), Some("/health")) => ("200 OK", "ok"),
        _ => ("404 Not Found", "not found"),
    };
    write!(tls, "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())?;
    tls.conn.send_close_notify();
    tls.flush()
}

/// Listen on 127.0.0.1:port with the given certificate chain and key; answer GET /health with 200 and body 'ok'.
/// Block forever.
pub fn serve(port: i64, cert_path: String, key_path: String) -> Result<(), String> {
    let config = Arc::new(server_config(&cert_path, &key_path)?);
    let port = u16::try_from(port).map_err(|_| format!("invalid port {port}"))?;
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    for tcp in listener.incoming().flatten() {
        let config = config.clone();
        std::thread::spawn(move || {
            let _ = handle(config, tcp);
        });
    }
    Ok(())
}
