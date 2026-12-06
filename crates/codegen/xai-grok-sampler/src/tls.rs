//! TLS policy for async sampling and shared HTTP clients.
//!
//! Keep this per-client: blocking exporters have a documented AWS-LC stack
//! overflow on Windows ARM64. Native-root transports keep their own roots.

/// TLS 1.3 with only X25519MLKEM768, retaining reqwest 0.12's WebPKI roots.
/// The HTTP/1.1 retry path must advertise only HTTP/1.1 in ALPN as before.
/// Unsupported peers fail the handshake; there is no classical retry.
pub fn client_config(http1_only: bool) -> rustls::ClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 hybrid policy must be supported")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = if http1_only {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    // Read extensions from the emitted TLS record, independently of the
    // config fields, to catch accidental TLS 1.2 or classical key shares.
    fn extension(hello: &[u8], kind: u16) -> &[u8] {
        let body = &hello[9..]; // record header and handshake header
        let mut i = 34; // legacy version and random
        i += 1 + usize::from(body[i]); // session ID
        i += 2 + usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
        i += 1 + usize::from(body[i]); // compression methods
        i += 2; // extensions length
        while i < body.len() {
            let tag = u16::from_be_bytes([body[i], body[i + 1]]);
            let len = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
            i += 4;
            if tag == kind {
                return &body[i..i + len];
            }
            i += len;
        }
        panic!("missing extension {kind}");
    }

    #[test]
    fn client_hello_offers_only_hybrid_kex_and_preserves_alpn() {
        for http1_only in [false, true] {
            let config = client_config(http1_only);
            let mut client = rustls::ClientConnection::new(
                std::sync::Arc::new(config),
                "example.com".try_into().unwrap(),
            )
            .unwrap();
            let mut hello = Vec::new();
            client.write_tls(&mut hello).unwrap();
            // supported_versions contains only TLS 1.3, and key_share has
            // one X25519MLKEM768 entry (0x11ec), with no classical share.
            assert_eq!(extension(&hello, 43), &[2, 3, 4]);
            let shares = extension(&hello, 51);
            assert_eq!(&shares[2..4], &[0x11, 0xec]);
            let share_len = usize::from(u16::from_be_bytes([shares[4], shares[5]]));
            assert_eq!(shares.len(), 6 + share_len);
            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut hello.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            let hello = accepted.client_hello();
            assert_eq!(
                hello.named_groups().unwrap(),
                &[rustls::NamedGroup::X25519MLKEM768]
            );
            let alpn: Vec<_> = hello.alpn().unwrap().collect();
            let expected: Vec<&[u8]> = if http1_only {
                vec![b"http/1.1"]
            } else {
                vec![b"h2", b"http/1.1"]
            };
            assert_eq!(alpn, expected);
        }
    }
}
