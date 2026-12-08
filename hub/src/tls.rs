//! TLS for the hub's outbound connections to full nodes.
//!
//! **Why this is not optional.** The hub holds every migration in plaintext and
//! then hands whole batches to the indexer. Without TLS on that hop the
//! enclave's PARENT host reads every request body in the clear, which means it
//! reads the entire batch a few seconds before the batch becomes public, plus
//! every tip query that drives the flush clock. An attested enclave whose
//! egress is plaintext is only attested about the part nobody was reading.
//!
//! **Dial an address, verify a NAME.** Exactly the split the shim's `BackendTls`
//! uses, and for the same reason: the hub resolves no names (the enclave's DNS
//! relay rule is for Caddy's certificate). `ZIH_INDEXERS`
//! therefore carries literal `IPv4:port` addresses, while `ZIH_INDEXER_TLS`
//! names what the certificate must say. That combination is stronger than either half alone: a
//! poisoned DNS answer has nothing to poison because no lookup happens, and a
//! hijacked address cannot present a valid certificate for the name.
//!
//! ALPN is `h2`. The hub broadcasts through an indexer's `CompactTxStreamer`,
//! and gRPC is HTTP/2 by definition, so an ALPN mismatch here does not degrade
//! gracefully: a server that honours ALPN would negotiate HTTP/1.1 and every
//! call would fail on a connection that looks perfectly healthy.
//!
//! The roots are compiled in (`webpki-roots`) rather than read from the
//! filesystem. An enclave has no system trust store to read, and a store the
//! operator could edit would let them substitute their own CA and quietly
//! terminate this hop themselves, which is the whole exposure this closes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::BoxError;

/// ALPN for gRPC, which is HTTP/2 only.
const ALPN_H2: &[u8] = b"h2";

/// Deadline over one probe: TCP connect, handshake and shutdown.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The provider every config here uses: `aws-lc-rs`, with X25519MLKEM768 first
/// (the `prefer-post-quantum` feature).
///
/// Passed explicitly rather than read from the process default: the mixnet
/// build enables both `ring` and `aws_lc_rs` on the same rustls, so an explicit
/// provider keeps our configs independent of the default and of call order.
pub fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Install [`provider`] as the process-wide `aws-lc-rs` default. Called once,
/// first in `main`; nym-sdk's rustls 0.23 clients read this default.
pub fn install_crypto_provider() -> Result<(), BoxError> {
    provider()
        .install_default()
        .map_err(|_| -> BoxError { "a rustls crypto provider was already installed".into() })
}

/// The post-quantum state of one probe round: `None` when zero handshakes
/// completed, `Some(true)` when every one used X25519MLKEM768, `Some(false)`
/// when any used another group.
pub fn pq_state(groups: impl IntoIterator<Item = NamedGroup>) -> Option<bool> {
    let mut any = false;
    for group in groups {
        if group != NamedGroup::X25519MLKEM768 {
            return Some(false);
        }
        any = true;
    }
    any.then_some(true)
}

/// A TLS client for the hub's indexer connections.
pub struct IndexerTls {
    connector: TlsConnector,
    /// The name verified against the server certificate. Deliberately distinct
    /// from the address dialled; see the module docs.
    server_name: ServerName<'static>,
    /// The `Host` header a request should carry: the verified name, not the
    /// dialled address. Any ingress in front of the node routes on this, so
    /// getting it wrong yields a 404 over a perfectly healthy TLS connection.
    authority: String,
}

impl IndexerTls {
    /// Verify every indexer against `sni_name` using the compiled-in WebPKI
    /// roots.
    ///
    /// One name for all endpoints, because they are expected to sit behind one
    /// ingress. If they ever need distinct names this becomes per-endpoint.
    pub fn new(sni_name: &str) -> Result<Self, BoxError> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(sni_name, roots)
    }

    /// [`Self::new`] against the given roots, so a test can run the production
    /// config against its own certificate.
    fn with_roots(sni_name: &str, roots: RootCertStore) -> Result<Self, BoxError> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // The default store keeps each server's group as a key-share hint, so
        // one classical ServerHello would make every later offer classical.
        // Cost: `ChainClient` dials per RPC, so each call is a full handshake.
        // shortcut: no PSK resumption; if the cost matters, use a custom
        // `ClientSessionStore` whose `set_kx_hint` does nothing.
        config.resumption = Resumption::disabled();
        config.alpn_protocols = vec![ALPN_H2.to_vec()];

        let server_name = ServerName::try_from(sni_name.to_owned())
            .map_err(|_| -> BoxError { format!("invalid indexer TLS name {sni_name:?}").into() })?;

        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
            authority: sni_name.to_owned(),
        })
    }

    /// The `Host` header value for requests over this connection.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Wrap an established TCP stream in TLS, verifying the configured name.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        stream: TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
        let _ = addr;
        Ok(self
            .connector
            .connect(self.server_name.clone(), stream)
            .await?)
    }

    /// Handshake with `addr` and return the key exchange group it chose.
    ///
    /// The same connector as traffic, so the same ClientHello. Writes and logs
    /// nothing; the probe task in `main` owns the result.
    pub async fn probe(&self, addr: SocketAddr) -> Result<NamedGroup, BoxError> {
        let handshake = async {
            let stream = TcpStream::connect(addr).await?;
            // Same socket options as traffic: with Nagle on, the multi-MSS
            // hybrid ClientHello arrives later and marks the probe.
            stream.set_nodelay(true)?;
            let mut tls = self.connect(addr, stream).await?;
            let group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name())
                .ok_or("the handshake reported no key exchange group")?;
            let _ = tls.shutdown().await;
            Ok(group)
        };
        tokio::time::timeout(PROBE_TIMEOUT, handshake)
            .await
            .map_err(|_| -> BoxError {
                format!("TLS probe of {addr} exceeded {PROBE_TIMEOUT:?}").into()
            })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustls::crypto::aws_lc_rs::kx_group;
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{HandshakeKind, ProtocolVersion, ServerConfig, SupportedProtocolVersion};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn a_dns_name_is_accepted() {
        assert!(IndexerTls::new("zebrad-rpc.shieldedinfra.net").is_ok());
    }

    #[test]
    fn a_garbage_name_is_refused_at_construction() {
        // Refused here, where the error is readable, rather than inside an
        // enclave with no console.
        assert!(IndexerTls::new("not a name").is_err());
    }

    #[test]
    fn the_authority_is_the_verified_name_not_an_address() {
        // The ingress in front of the node routes on this. An address here
        // matches no host rule and answers 404 over a healthy connection.
        let tls = IndexerTls::new("zebrad-rpc.shieldedinfra.net").expect("valid name");
        assert_eq!(tls.authority(), "zebrad-rpc.shieldedinfra.net");
    }

    /// A self-signed certificate for `localhost`, and a root store that
    /// trusts it.
    struct Fixture {
        roots: RootCertStore,
        cert: CertificateDer<'static>,
        key: Vec<u8>,
    }

    fn fixture() -> Fixture {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("self-signed certificate");
        let cert = certified.cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots
            .add(cert.clone())
            .expect("the certificate is a valid anchor");
        Fixture {
            roots,
            cert,
            key: certified.key_pair.serialize_der(),
        }
    }

    fn server_config(
        fixture: &Fixture,
        kx_groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> ServerConfig {
        let provider = CryptoProvider {
            kx_groups,
            ..provider()
        };
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![fixture.cert.clone()],
                PrivateKeyDer::Pkcs8(fixture.key.clone().into()),
            )
            .expect("certificate and key")
    }

    /// A loopback TLS server that completes each handshake and closes.
    async fn serve(config: ServerConfig) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local address");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        addr
    }

    async fn handshake(
        tls: &IndexerTls,
        addr: SocketAddr,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
        let stream = TcpStream::connect(addr).await?;
        tls.connect(addr, stream).await
    }

    fn group_of(stream: &tokio_rustls::client::TlsStream<TcpStream>) -> Option<NamedGroup> {
        stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    }

    fn client(fixture: &Fixture) -> IndexerTls {
        IndexerTls::with_roots("localhost", fixture.roots.clone()).expect("valid name")
    }

    const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

    #[test]
    fn x25519mlkem768_is_the_first_group() {
        assert_eq!(provider().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn pq_state_needs_every_handshake_to_be_hybrid() {
        assert_eq!(pq_state([]), None);
        assert_eq!(
            pq_state([NamedGroup::X25519MLKEM768, NamedGroup::X25519MLKEM768]),
            Some(true)
        );
        assert_eq!(
            pq_state([NamedGroup::X25519MLKEM768, NamedGroup::X25519]),
            Some(false)
        );
    }

    #[tokio::test]
    async fn a_hybrid_server_negotiates_x25519mlkem768_over_tls13() {
        let fixture = fixture();
        let addr = serve(server_config(&fixture, provider().kx_groups, TLS13)).await;
        let stream = handshake(&client(&fixture), addr).await.expect("handshake");
        let (_, conn) = stream.get_ref();
        assert_eq!(group_of(&stream), Some(NamedGroup::X25519MLKEM768));
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(conn.handshake_kind(), Some(HandshakeKind::Full));
    }

    #[tokio::test]
    async fn a_tls12_only_server_fails_the_handshake() {
        let fixture = fixture();
        let addr = serve(server_config(
            &fixture,
            provider().kx_groups,
            &[&rustls::version::TLS12],
        ))
        .await;
        assert!(handshake(&client(&fixture), addr).await.is_err());
    }

    #[tokio::test]
    async fn a_classical_handshake_leaves_no_key_share_hint_for_the_next() {
        // Same config, same name. With the default resumption store, the
        // X25519 answer would make the second ClientHello offer an X25519 share
        // alone. A rustls server then still reaches X25519MLKEM768, but only
        // through a HelloRetryRequest, so the handshake kind is the signal; a
        // server that prefers X25519 would stay classical.
        let fixture = fixture();
        let tls = client(&fixture);
        let classical = serve(server_config(&fixture, vec![kx_group::X25519], TLS13)).await;
        let hybrid = serve(server_config(&fixture, provider().kx_groups, TLS13)).await;

        let first = handshake(&tls, classical)
            .await
            .expect("classical handshake");
        assert_eq!(group_of(&first), Some(NamedGroup::X25519));
        let second = handshake(&tls, hybrid).await.expect("hybrid handshake");
        assert_eq!(group_of(&second), Some(NamedGroup::X25519MLKEM768));
        assert_eq!(
            second.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Full)
        );
    }

    #[tokio::test]
    async fn a_rustls_server_selects_in_the_client_order() {
        let fixture = fixture();
        let addr = serve(server_config(
            &fixture,
            vec![kx_group::X25519, kx_group::X25519MLKEM768],
            TLS13,
        ))
        .await;
        let stream = handshake(&client(&fixture), addr).await.expect("handshake");
        assert_eq!(group_of(&stream), Some(NamedGroup::X25519MLKEM768));
    }

    #[tokio::test]
    async fn the_probe_reports_the_group_the_server_chose() {
        let fixture = fixture();
        let tls = client(&fixture);
        let hybrid = serve(server_config(&fixture, provider().kx_groups, TLS13)).await;
        let classical = serve(server_config(&fixture, vec![kx_group::X25519], TLS13)).await;
        assert_eq!(
            tls.probe(hybrid).await.expect("probe"),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            tls.probe(classical).await.expect("probe"),
            NamedGroup::X25519
        );
    }
}
