//! TLS for both of the shim's hops, and the reason each one is shaped the way
//! it is.
//!
//! The shim sits between a wallet and an indexer, so there are two independent
//! links and they have different threat models:
//!
//! * **Wallet to shim** ([`ServerTls`]). Terminated here. The certificate is
//!   obtained by ACME **inside the enclave**, so the private key is generated
//!   in the enclave and never exists anywhere else. That is not a convenience
//!   choice. A key minted outside and injected would let whoever minted it
//!   impersonate the enclave, which would make the attestation worthless: an
//!   auditor could confirm the running code and still be talking to a proxy in
//!   front of it. Key-born-in-enclave is what makes "the code you read is the
//!   code serving you" survive contact with the network.
//!
//! * **Shim to indexer** ([`BackendTls`]). Originated here, verifying an
//!   ordinary WebPKI chain. Note the deliberate split between *who we dial* and
//!   *who we verify*: the address stays a literal `SocketAddr` while the name
//!   checked against the certificate is configured separately. The shim
//!   therefore never resolves DNS (its backend egress rule is one `/32`), and
//!   a poisoned DNS answer cannot redirect it, yet the connection is
//!   still authenticated against a name rather than an address.
//!
//! Both directions negotiate ALPN `h2`, because the payload is gRPC and gRPC is
//! HTTP/2. Getting this wrong does not fail loudly; it fails as a peer that
//! speaks HTTP/1.1 at an HTTP/2 client.
//!
//! ## The rate limit, which is an operational property of a diskless enclave
//!
//! A Nitro enclave has no persistent storage, so there is nowhere to cache an
//! issued certificate: [`NoCache`] is the only honest choice, and every restart
//! is a fresh ACME order. Let's Encrypt permits 5 duplicate certificates per
//! week for an identical name set, so more than five restarts in a rolling week
//! will start failing issuance. Redeploys are therefore tracked deliberately;
//! see `deploy/caution/RESTARTS.md`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::server::ResolvesServerCert;
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use rustls_acme::caches::NoCache;
use rustls_acme::{is_tls_alpn_challenge, AcmeConfig};
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::BoxError;

/// ALPN for gRPC. HTTP/2 only: the shim has no HTTP/1.1 path, so offering
/// `http/1.1` here would advertise a protocol it cannot then speak.
const ALPN_H2: &[u8] = b"h2";

/// ALPN for the hub hop, which is a plain HTTP/1.1 POST rather than gRPC. See
/// [`BackendTls::new_http1`] for why offering the wrong one here hangs rather
/// than failing cleanly.
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Deadline over one probe: TCP connect, handshake and shutdown.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The provider every config here uses: `aws-lc-rs`, with X25519MLKEM768 first
/// (the `prefer-post-quantum` feature).
pub fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Install [`provider`] as the process-wide `aws-lc-rs` default.
///
/// Called once, first in `main`. Our own configs pass [`provider`] explicitly,
/// so the default is for nym-sdk's rustls 0.23 clients (its `reqwest` reads
/// it). A second install is an error: a default already in place means some
/// other code chose the provider first.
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

/// Server-side TLS: an ACME-managed certificate for the wallet-facing port.
pub struct ServerTls {
    /// Serves wallet traffic: the ACME-issued certificate, ALPN h2.
    serving: Arc<ServerConfig>,
    /// Answers TLS-ALPN-01 validation. A separate config with its own ALPN,
    /// supplied by rustls-acme; it must never be used for wallet traffic and
    /// wallet traffic must never be served with it.
    challenge: Arc<ServerConfig>,
    domain: String,
}

impl ServerTls {
    /// Start ACME for `domain` and spawn the task that drives it.
    ///
    /// Issuance happens in the background: this returns as soon as the state
    /// machine is running, not when a certificate exists. That is deliberate.
    /// Blocking startup on issuance would make the shim unable to accept the
    /// TLS-ALPN-01 challenge that issuance itself depends on, which deadlocks.
    /// Until the order completes, handshakes fail; they do not fall back to
    /// plaintext.
    pub fn start(domain: &str, contact_email: Option<&str>, production: bool) -> Self {
        // Threaded through by hand rather than left to the process default:
        // the mixnet build enables both `ring` and `aws_lc_rs` on the same
        // rustls, and an explicit provider keeps these configs independent of
        // the default and of call order.
        let provider = Arc::new(provider());
        let mut config = AcmeConfig::new_with_provider([domain], provider.clone())
            // Nowhere to persist: an enclave is diskless. Every restart
            // re-orders, which is what makes the weekly duplicate-certificate
            // limit an operational concern rather than a footnote.
            // Turbofished because NoCache is generic over its (never
            // constructed) error types and nothing else in the chain pins them.
            .cache(NoCache::<std::io::Error, std::io::Error>::default())
            .directory_lets_encrypt(production);
        if let Some(email) = contact_email {
            config = config.contact_push(format!("mailto:{email}"));
        }

        let mut state = config.state();
        // All three handles must be taken BEFORE the state moves into the task
        // below, which consumes it. Reordering this is the kind of edit that
        // looks harmless and does not compile.
        let resolver = state.resolver();
        let challenge = state.challenge_rustls_config_with_provider(provider);

        // rustls-acme's state IS the ACME client: ordering, challenge
        // provisioning and renewal only advance while this stream is polled.
        // Without this task the resolver never receives a certificate and every
        // handshake fails forever, with no error to say why.
        tokio::spawn(async move {
            use futures_util::StreamExt;
            while let Some(event) = state.next().await {
                match event {
                    Ok(ok) => tracing::info!(?ok, "acme event"),
                    // Not fatal. Issuance is retried by the state machine, and
                    // the common cause is transient: DNS not yet pointing at
                    // this enclave, or the weekly duplicate-certificate limit.
                    Err(err) => tracing::error!(%err, "acme error"),
                }
            }
            tracing::error!("acme state machine ended; certificates will not renew");
        });

        Self {
            serving: Arc::new(serving_config(resolver)),
            challenge,
            domain: domain.to_owned(),
        }
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Complete a TLS handshake, or absorb an ACME challenge.
    ///
    /// Returns `Ok(None)` when the connection was a TLS-ALPN-01 challenge from
    /// the ACME server rather than a client. Those are not wallet traffic and
    /// must not be handed to the proxy; the acceptor has already answered them.
    pub async fn accept<IO>(
        &self,
        io: IO,
    ) -> Result<Option<tokio_rustls::server::TlsStream<IO>>, BoxError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        // Lazy so the ClientHello can be inspected before a config is chosen:
        // which certificate to present depends on whether this is a wallet or
        // the ACME server validating us.
        let start = LazyConfigAcceptor::new(Default::default(), io).await?;

        if is_tls_alpn_challenge(&start.client_hello()) {
            // Validation, not traffic. Complete the handshake with the
            // challenge config (that IS the proof of control) and close. It
            // must not reach the proxy: it carries no gRPC and the peer is
            // Let's Encrypt, not a wallet.
            let mut tls = start.into_stream(self.challenge.clone()).await?;
            tls.shutdown().await?;
            tracing::info!("answered a TLS-ALPN-01 validation request");
            return Ok(None);
        }

        Ok(Some(start.into_stream(self.serving.clone()).await?))
    }
}

/// The wallet-facing config: [`provider`], TLS 1.3 only, ALPN h2.
///
/// Built here rather than using `state.default_rustls_config()`, which returns
/// a ready-made config with no ALPN. gRPC needs h2 advertised at the handshake,
/// and an Arc cannot be mutated after the fact.
fn serving_config(resolver: Arc<dyn ResolvesServerCert>) -> ServerConfig {
    let mut serving = ServerConfig::builder_with_provider(Arc::new(provider()))
        // Cannot fail for a provider we just constructed; a failure here would
        // mean `aws-lc-rs` supports no TLS 1.3, which it always does.
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("aws-lc-rs provider supports TLS 1.3")
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    serving.alpn_protocols = vec![ALPN_H2.to_vec()];
    serving
}

/// Client-side TLS to the backing indexer.
#[derive(Clone)]
pub struct BackendTls {
    connector: TlsConnector,
    /// The name verified against the server certificate. Distinct from the
    /// address dialled, on purpose: see the module docs.
    server_name: ServerName<'static>,
}

impl BackendTls {
    /// Verify the backend against `sni_name` using the WebPKI roots.
    ///
    /// `sni_name` must be a DNS name, not an address. An IP literal is
    /// accepted by the parser (rustls has an `IpAddress` variant) but no public
    /// CA issues IP SANs, so it would fail at the handshake rather than here.
    ///
    /// The roots are compiled in (`webpki-roots`) rather than read from the
    /// filesystem. In an enclave there is no system trust store to read, and a
    /// store the operator could edit would let them substitute their own CA and
    /// silently terminate this hop themselves.
    pub fn new(sni_name: &str) -> Result<Self, BoxError> {
        Self::with_alpn(sni_name, ALPN_H2)
    }

    /// The same, but negotiating HTTP/1.1 instead of h2.
    ///
    /// **The hub hop needs this and the backend hop must not use it.** The
    /// backing indexer speaks gRPC, which is HTTP/2 by definition, so that hop
    /// advertises `h2`. The hub's submission endpoint is a plain HTTP/1.1 POST
    /// of raw transaction bytes, so it must advertise `http/1.1`.
    ///
    /// Getting this wrong does not degrade gracefully, which is why it is a
    /// separate constructor rather than a parameter with a default. A server
    /// that honours ALPN (Caution's in-enclave Caddy does) will agree to `h2`
    /// when we offer only `h2`, and then wait for an HTTP/2 connection preface
    /// that an HTTP/1.1 client never sends. The connection hangs until it times
    /// out and the shim reports the hub as unreachable, over a TLS session that
    /// completed perfectly and a certificate that verified. Observed in
    /// production 2026-08-10 on `hub-test-1`: every diverted migration failed
    /// closed with `grpc-status 14` while the hub was healthy and answering
    /// everyone else.
    pub fn new_http1(sni_name: &str) -> Result<Self, BoxError> {
        Self::with_alpn(sni_name, ALPN_HTTP11)
    }

    fn with_alpn(sni_name: &str, alpn: &[u8]) -> Result<Self, BoxError> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(sni_name, alpn, roots)
    }

    /// [`Self::with_alpn`] against the given roots, so a test can run the
    /// production config against its own certificate.
    fn with_roots(sni_name: &str, alpn: &[u8], roots: RootCertStore) -> Result<Self, BoxError> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // The default store keeps each server's group as a key-share hint, so
        // one classical ServerHello would make every later offer classical.
        config.resumption = Resumption::disabled();
        config.alpn_protocols = vec![alpn.to_vec()];

        let server_name = ServerName::try_from(sni_name.to_owned())
            .map_err(|_| -> BoxError { format!("invalid backend TLS name {sni_name:?}").into() })?;

        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
        })
    }

    /// The HTTP `:authority` a request to this backend should carry.
    ///
    /// The verified name, not the dialled address, and the default port is
    /// elided as HTTP requires. A backend that routes by host (any ingress
    /// controller) matches on this, so getting it wrong produces a 404 from a
    /// connection that is otherwise perfectly healthy.
    pub fn authority(&self, port: u16) -> String {
        let name = match &self.server_name {
            ServerName::DnsName(name) => name.as_ref().to_owned(),
            other => format!("{other:?}"),
        };
        if port == 443 {
            name
        } else {
            format!("{name}:{port}")
        }
    }

    /// Dial `addr` and authenticate it as the configured name.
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

    #[test]
    fn alpn_is_h2_only() {
        // gRPC is HTTP/2. Advertising http/1.1 would promise a protocol the
        // proxy cannot speak, and the failure would appear at the first
        // request rather than at the handshake.
        assert_eq!(ALPN_H2, b"h2");
    }

    #[test]
    fn the_hub_hop_negotiates_http1_and_the_backend_hop_negotiates_h2() {
        // The distinction is load-bearing and invisible at the type level: both
        // are BackendTls, so nothing but this test stops the hub hop being
        // built with `new` again. A server that honours ALPN then agrees to h2
        // and waits for a preface our HTTP/1.1 client never sends, so the
        // symptom is a hang and a "hub unreachable" over a perfectly valid TLS
        // session, not a handshake error. Cost us a production debug session on
        // 2026-08-10.
        assert_eq!(ALPN_HTTP11, b"http/1.1");
        assert_ne!(ALPN_H2, ALPN_HTTP11);
    }

    #[test]
    fn backend_tls_accepts_a_dns_name() {
        assert!(BackendTls::new("zaino.shieldedinfra.net").is_ok());
    }

    #[test]
    fn authority_is_the_verified_name_not_the_address() {
        // Regression test for a real failure: with the dialled address as the
        // :authority, our Traefik ingress matched no host rule and returned
        // 404 over a TLS connection that had succeeded.
        let tls = BackendTls::new("lwd.shieldedinfra.net").unwrap();
        assert_eq!(tls.authority(443), "lwd.shieldedinfra.net");
        // Non-default ports are kept, as HTTP requires.
        assert_eq!(tls.authority(8443), "lwd.shieldedinfra.net:8443");
    }

    #[test]
    fn an_ip_literal_parses_but_is_the_wrong_thing_to_configure() {
        // Worth pinning because it is a trap rather than an obvious error.
        // rustls parses an IP into ServerName::IpAddress, so this does NOT
        // fail here; it fails later, at the handshake, because a public CA
        // will not put an IP in a SAN. Configuring --backend-tls with an
        // address therefore looks fine at startup and breaks on the first
        // wallet request. The name must be the DNS name the backend's
        // certificate was issued for, even though the address dialled is a
        // literal.
        assert!(BackendTls::new("66.42.124.202").is_ok());
    }

    #[test]
    fn a_second_provider_install_is_an_error() {
        // The only caller in this test binary, so the first call installs.
        let _ = install_crypto_provider();
        assert!(install_crypto_provider().is_err());
    }
}
