//! Per-client hybrid-only TLS for async transports. Do not install this as the
//! process provider: blocking exporters have a Windows ARM64 stack limitation.

use std::sync::Arc;

use rustls::{ClientConfig, ConfigBuilder, RootCertStore, WantsVerifier};
use rustls_platform_verifier::BuilderVerifierExt;

fn builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 hybrid policy must be supported")
}

/// WebPKI trust for voice WSS. No HTTP ALPN is added to WebSocket connections.
pub fn webpki_config() -> ClientConfig {
    builder()
        .with_root_certificates(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
        .with_no_client_auth()
}

/// Native trust for computer-hub WSS, retaining normal certificate validation.
pub fn native_config() -> Result<ClientConfig, std::io::Error> {
    let certs = rustls_native_certs::load_native_certs();
    if certs.certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "no native root CA certificates found (errors: {:?})",
                certs.errors
            ),
        ));
    }
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certs.certs);
    Ok(builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn http_alpn(mut config: ClientConfig) -> ClientConfig {
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// reqwest 0.12's WebPKI trust and HTTP/2 plus HTTP/1.1 ALPN.
pub fn webpki_http_config() -> ClientConfig {
    http_alpn(webpki_config())
}

/// reqwest 0.13's platform verifier, including OS trust and revocation policy.
pub fn platform_http_config() -> Result<ClientConfig, rustls::Error> {
    let mut config = builder().with_platform_verifier()?.with_no_client_auth();
    // The isolated reqwest 0.13 stack has no http2 feature. Advertising h2
    // would let a server select a protocol that these clients cannot speak.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_emit_only_tls13_hybrid_groups_and_share() {
        for (config, expected_alpn) in [
            (webpki_config(), vec![]),
            (
                webpki_http_config(),
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            ),
            (platform_http_config().unwrap(), vec![b"http/1.1".to_vec()]),
            (native_config().unwrap(), vec![]),
        ] {
            assert_eq!(config.alpn_protocols, expected_alpn);
            let alpn = config.alpn_protocols.clone();
            let mut client =
                rustls::ClientConnection::new(Arc::new(config), "example.com".try_into().unwrap())
                    .unwrap();
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut wire.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            assert_eq!(
                accepted.client_hello().named_groups().unwrap(),
                &[rustls::NamedGroup::X25519MLKEM768]
            );
            let actual: Vec<_> = accepted
                .client_hello()
                .alpn()
                .into_iter()
                .flatten()
                .map(<[u8]>::to_vec)
                .collect();
            assert_eq!(actual, alpn);
            // Independent wire checks for supported_versions and key_share.
            let body = &wire[9..];
            let mut i = 34;
            i += 1 + usize::from(body[i]);
            i += 2 + usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
            i += 1 + usize::from(body[i]);
            i += 2;
            let mut checked = 0;
            while i < body.len() {
                let tag = u16::from_be_bytes([body[i], body[i + 1]]);
                let len = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
                let ext = &body[i + 4..i + 4 + len];
                if tag == 43 {
                    assert_eq!(ext, &[2, 3, 4]);
                    checked += 1;
                }
                if tag == 51 {
                    assert_eq!(&ext[2..4], &[0x11, 0xec]);
                    assert_eq!(
                        ext.len(),
                        6 + usize::from(u16::from_be_bytes([ext[4], ext[5]]))
                    );
                    checked += 1;
                }
                i += 4 + len;
            }
            assert_eq!(checked, 2);
        }
    }
}
