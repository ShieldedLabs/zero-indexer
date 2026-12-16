//! The Caution control-plane relay gate ([`CautionRelay`]).
//!
//! `handle` owns `/attestation` and `/.well-known/caution/health` ONLY when the
//! relay is enabled; disabled, the shim is a pure proxy and both paths are
//! forwarded to the operator's indexer like any other request. The
//! connection-counting backend from `common` is the assertion, exactly as it is
//! for the divert tests: an enabled relay MUST keep these paths off the operator,
//! a disabled one MUST forward them. Regression guard for the `a6063ef` h2c
//! workaround being made configurable rather than unconditional.
//!
//! The second half holds the limits on the `/attestation` relay, against a
//! counting HTTP/1.1 stub of bootproofd. The deadline tests start on the real
//! clock, wait for the stub's signal, and pause the clock only then.

mod common;

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client_h2;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use zero_indexer_shim::proxy::{CAUTION_ATTESTATION, CAUTION_HEALTH, UPSTREAM_HEAD_TIMEOUT};
use zero_indexer_shim::CautionRelay;

use common::{bounded, connect_h2, dead_addr, spawn_counting_backend};

/// Start a shim in front of `backend` with a chosen relay config. Mirrors
/// `common::spawn_forward_only_shim`, but the relay is the variable under test.
async fn spawn_shim(backend: SocketAddr, caution: CautionRelay) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = zero_indexer_shim::serve_with_shutdown(
            listener,
            backend,
            None,
            None,
            caution,
            false,
            zero_indexer_shim::nym::MixnetStatus::default(),
            std::future::pending::<()>(),
        )
        .await;
    });
    addr
}

/// Send one request to `path` and return its HTTP status, draining the body.
async fn request_path(
    sender: &mut client_h2::SendRequest<BoxBody<Bytes, Infallible>>,
    shim: SocketAddr,
    method: &str,
    path: &str,
) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{shim}{path}"))
        .body(Full::new(Bytes::new()).boxed())
        .unwrap();
    sender.ready().await.unwrap();
    let response = bounded(sender.send_request(request)).await.unwrap();
    let status = response.status();
    let _ = bounded(response.into_body().collect()).await;
    status
}

/// Send one request and return its body as a string.
async fn body_of(
    sender: &mut client_h2::SendRequest<BoxBody<Bytes, Infallible>>,
    shim: SocketAddr,
    method: &str,
    path: &str,
) -> String {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{shim}{path}"))
        .body(Full::new(Bytes::new()).boxed())
        .unwrap();
    sender.ready().await.unwrap();
    let response = bounded(sender.send_request(request)).await.unwrap();
    let body = bounded(response.into_body().collect()).await.unwrap();
    String::from_utf8_lossy(&body.to_bytes()).into_owned()
}

/// The shim's own operator endpoints are answered LOCALLY and never proxied.
///
/// The point is observability on an attested shim, which has no SSH: without
/// these, a shim whose mixnet client is dead is indistinguishable from a healthy
/// one, because dispatch-only submit answers the wallet before the mixnet is
/// involved. The operator's indexer staying at zero connections is what proves
/// these are ours and not forwarded.
#[tokio::test]
async fn the_shim_serves_its_own_status_and_never_proxies_it() {
    use zero_indexer_shim::nym::MixnetStatus;

    let connections = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(connections.clone()).await;

    let status = MixnetStatus::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shim = listener.local_addr().unwrap();
    let served = status.clone();
    tokio::spawn(async move {
        let _ = zero_indexer_shim::serve_with_shutdown(
            listener,
            backend,
            None,
            None,
            CautionRelay::default(),
            false,
            served,
            std::future::pending::<()>(),
        )
        .await;
    });

    let mut client = connect_h2(shim).await;

    // Liveness.
    assert_eq!(
        request_path(&mut client, shim, "GET", "/healthz").await,
        StatusCode::OK
    );

    // A forward-only shim reports honestly that diversion is not configured,
    // rather than claiming health it cannot have.
    let body = body_of(&mut client, shim, "GET", "/nym-status").await;
    assert!(
        body.contains("\"diversion_configured\":false"),
        "forward-only shim should not claim diversion: {body}"
    );
    assert!(body.contains("\"diversion_transport\":null"), "{body}");

    // Once the driver has published its lifecycle, the endpoint reflects it.
    status.set_configured();
    status.set_connected();
    let body = body_of(&mut client, shim, "GET", "/nym-status").await;
    assert!(body.contains("\"diversion_configured\":true"), "{body}");
    assert!(body.contains("\"diversion_transport\":\"nym\""), "{body}");
    assert!(body.contains("\"mixnet_connected\":true"), "{body}");

    // Connected: /healthz agrees. Checked here and at every state below,
    // because /healthz used to answer 200 unconditionally -- an uptime monitor
    // on an attested shim whose client had died saw "ok", the exact blind spot
    // the endpoint was added to close -- and this test passed either way. The
    // property that matters is that the two endpoints cannot DISAGREE with the
    // object they both read.
    assert_eq!(
        request_path(&mut client, shim, "GET", "/healthz").await,
        StatusCode::OK,
        "connected with diversion configured must be healthy"
    );

    // A death is visible, which is the whole point: this is the state that
    // silently swallows migrations. And /healthz must say so too: 503, not 200.
    status.set_died();
    let body = body_of(&mut client, shim, "GET", "/nym-status").await;
    assert!(body.contains("\"mixnet_connected\":false"), "{body}");
    assert!(body.contains("\"client_deaths\":1"), "{body}");
    assert_eq!(
        request_path(&mut client, shim, "GET", "/healthz").await,
        StatusCode::SERVICE_UNAVAILABLE,
        "a dead client with diversion configured must NOT read as healthy"
    );

    // Rebuild failing: still down, and the run of failures is visible.
    status.set_rebuild_failed();
    let body = body_of(&mut client, shim, "GET", "/nym-status").await;
    assert!(body.contains("\"mixnet_connected\":false"), "{body}");
    assert!(
        body.contains("\"consecutive_rebuild_failures\":1"),
        "{body}"
    );
    assert_eq!(
        request_path(&mut client, shim, "GET", "/healthz").await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Reconnected: healthy again, the failure run resets, and deaths are
    // CUMULATIVE -- a reconnect does not erase the history an operator reads
    // churn from. If this ever resets to 0 the client_deaths alerting rule in
    // OPERATORS.md is silently defeated.
    status.set_connected();
    let body = body_of(&mut client, shim, "GET", "/nym-status").await;
    assert!(body.contains("\"mixnet_connected\":true"), "{body}");
    assert!(
        body.contains("\"consecutive_rebuild_failures\":0"),
        "{body}"
    );
    assert!(
        body.contains("\"client_deaths\":1"),
        "deaths are cumulative and must survive a reconnect: {body}"
    );
    assert_eq!(
        request_path(&mut client, shim, "GET", "/healthz").await,
        StatusCode::OK,
        "reconnected must be healthy again"
    );

    // NEVER an oracle for user traffic: no send counts, no timestamps, no txids,
    // and never the shim's own address (its sender identity).
    for forbidden in [
        "txid",
        "last",
        "sent",
        "diverted",
        "migration",
        "queue",
        "address",
        "depth",
        "pending",
    ] {
        assert!(
            !body.contains(forbidden),
            "status must not expose '{forbidden}': {body}"
        );
    }

    // And none of it was proxied to the operator's indexer.
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "the shim's own endpoints must be answered locally"
    );
}

/// A clearnet shim (`--hub`) reports diversion on, over clearnet, and its
/// `/healthz` stays 200: it has no mixnet client to wait for. It used to report
/// `diversion_configured: false`, which read exactly like a forward-only shim.
#[tokio::test]
async fn a_clearnet_shim_reports_its_diversion() {
    use zero_indexer_shim::nym::MixnetStatus;

    let connections = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(connections.clone()).await;

    let status = MixnetStatus::default();
    status.set_clearnet_diversion();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shim = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = zero_indexer_shim::serve_with_shutdown(
            listener,
            backend,
            None,
            None,
            CautionRelay::default(),
            false,
            status,
            std::future::pending::<()>(),
        )
        .await;
    });

    let mut client = connect_h2(shim).await;
    let body = body_of(&mut client, shim, "GET", "/nym-status").await;
    assert!(body.contains("\"diversion_configured\":true"), "{body}");
    assert!(
        body.contains("\"diversion_transport\":\"clearnet\""),
        "{body}"
    );
    assert!(body.contains("\"mixnet_connected\":false"), "{body}");
    assert_eq!(
        request_path(&mut client, shim, "GET", "/healthz").await,
        StatusCode::OK
    );
    assert_eq!(connections.load(Ordering::SeqCst), 0);
}

/// With the relay OFF, `/attestation` is not special: it dials the operator like
/// any pass-through path. The connection count going up is the proof.
#[tokio::test]
async fn disabled_relay_forwards_caution_paths_to_the_operator() {
    let connections = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(connections.clone()).await;
    // bootproofd deliberately unreachable: with the relay OFF it must never be
    // dialled anyway, so the address is immaterial.
    let shim = spawn_shim(
        backend,
        CautionRelay {
            enabled: false,
            bootproofd_addr: Arc::from("127.0.0.1:1"),
        },
    )
    .await;

    let mut client = connect_h2(shim).await;
    // The stub operator answers any path with a 200 gRPC frame.
    let status = request_path(&mut client, shim, "POST", CAUTION_ATTESTATION).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        connections.load(Ordering::SeqCst) >= 1,
        "a disabled relay must forward /attestation to the operator's indexer"
    );
}

/// With the relay ON, neither control-plane path reaches the operator:
/// `/attestation` is relayed to bootproofd (here a dead address, so it fails
/// rather than ever dialling the operator) and `/health` is answered locally.
#[tokio::test]
async fn enabled_relay_keeps_caution_paths_off_the_operator() {
    let connections = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(connections.clone()).await;
    // A dead bootproofd address: the relay tries it (and fails) instead of ever
    // dialling the operator, which is the property under test.
    let dead = dead_addr().await;
    let shim = spawn_shim(
        backend,
        CautionRelay {
            enabled: true,
            bootproofd_addr: Arc::from(dead.to_string()),
        },
    )
    .await;

    let mut client = connect_h2(shim).await;
    // Relayed to (dead) bootproofd, never the operator.
    let _ = request_path(&mut client, shim, "POST", CAUTION_ATTESTATION).await;
    // Answered locally with 200.
    let health = request_path(&mut client, shim, "GET", CAUTION_HEALTH).await;
    assert_eq!(health, StatusCode::OK, "health is answered locally");

    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "an enabled relay must keep Caution's control-plane paths off the operator"
    );
}

/// Mirrors `proxy::MAX_ATTESTATION_RELAYS`.
const RELAYS: usize = 16;

/// Mirrors `proxy::MAX_ATTESTATION_BODY_BYTES`.
const BODY_CAP: usize = 64 * 1024;

/// Mirrors `proxy::ATTESTATION_CONN_TIMEOUT`.
const ATTESTATION_CONN_TIMEOUT: Duration = Duration::from_secs(60);

/// Mirrors `intercept::BODY_READ_TIMEOUT`.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Mirrors `proxy::DIAL_TIMEOUT`.
#[cfg(target_os = "linux")]
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// What the bootproofd stub does once it holds a whole request.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Answer 200.
    Reply,
    /// Wait for `Reply`.
    Hold,
    /// Send the response head and part of the body, then nothing.
    Stall,
}

/// One request as bootproofd received it.
struct Seen {
    head: String,
    body: Vec<u8>,
}

impl Seen {
    fn content_lengths(&self) -> Vec<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map(|(_, value)| value)
            .collect()
    }
}

/// A counting HTTP/1.1 stub of bootproofd.
struct Bootproofd {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    mode: watch::Sender<Mode>,
    seen: mpsc::UnboundedReceiver<Seen>,
    eof: mpsc::UnboundedReceiver<()>,
}

async fn spawn_bootproofd(mode: Mode) -> Bootproofd {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let (mode, mode_rx) = watch::channel(mode);
    let (seen_tx, seen) = mpsc::unbounded_channel();
    let (eof_tx, eof) = mpsc::unbounded_channel();
    let counter = connections.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_bootproofd(
                stream,
                mode_rx.clone(),
                seen_tx.clone(),
                eof_tx.clone(),
            ));
        }
    });
    Bootproofd {
        addr,
        connections,
        mode,
        seen,
        eof,
    }
}

async fn serve_bootproofd(
    mut stream: TcpStream,
    mut mode: watch::Receiver<Mode>,
    seen_tx: mpsc::UnboundedSender<Seen>,
    eof_tx: mpsc::UnboundedSender<()>,
) {
    let mut raw = Vec::new();
    let head_len = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        if stream.read_buf(&mut raw).await.unwrap_or(0) == 0 {
            return;
        }
    };
    let mut seen = Seen {
        head: String::from_utf8(raw[..head_len].to_vec()).unwrap(),
        body: raw.split_off(head_len),
    };
    let len = seen
        .content_lengths()
        .first()
        .map_or(0, |len| len.parse().unwrap());
    while seen.body.len() < len {
        if stream.read_buf(&mut seen.body).await.unwrap_or(0) == 0 {
            return;
        }
    }
    let _ = seen_tx.send(seen);

    let first = *mode.borrow();
    let mut sink = [0u8; 64];
    match first {
        Mode::Stall => {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nproof")
                .await;
        }
        Mode::Reply | Mode::Hold => tokio::select! {
            // The guard that `wait_for` returns is not `Send`, so it ends here.
            () = async { drop(mode.wait_for(|mode| *mode == Mode::Reply).await) } => {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nproof")
                    .await;
            }
            _ = stream.read(&mut sink) => {}
        },
    }
    while !matches!(stream.read(&mut sink).await, Ok(0) | Err(_)) {}
    let _ = eof_tx.send(());
}

/// A shim whose relay dials `bootproofd`.
async fn spawn_relay(bootproofd: SocketAddr) -> SocketAddr {
    spawn_shim(
        dead_addr().await,
        CautionRelay {
            enabled: true,
            bootproofd_addr: Arc::from(bootproofd.to_string()),
        },
    )
    .await
}

type Sender = client_h2::SendRequest<BoxBody<Bytes, Infallible>>;

/// Send one request to `path` and return its response, body unread.
fn attest(
    sender: &Sender,
    shim: SocketAddr,
    method: &str,
    path: &str,
    body: BoxBody<Bytes, Infallible>,
) -> impl Future<Output = Response<Incoming>> + Send + 'static {
    let mut sender = sender.clone();
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{shim}{path}"))
        .body(body)
        .unwrap();
    async move {
        sender.ready().await.unwrap();
        sender.send_request(request).await.unwrap()
    }
}

/// POST `/attestation` with a small sized body.
fn post(
    sender: &Sender,
    shim: SocketAddr,
) -> impl Future<Output = Response<Incoming>> + Send + 'static {
    let body = Full::new(Bytes::from_static(b"nonce")).boxed();
    attest(sender, shim, "POST", CAUTION_ATTESTATION, body)
}

/// Open `RELAYS` POSTs of `/attestation`, each with the body that `body` makes.
fn post_all(
    sender: &Sender,
    shim: SocketAddr,
    body: impl Fn() -> BoxBody<Bytes, Infallible>,
) -> Vec<JoinHandle<Response<Incoming>>> {
    (0..RELAYS)
        .map(|_| tokio::spawn(attest(sender, shim, "POST", CAUTION_ATTESTATION, body())))
        .collect()
}

/// Hold `RELAYS` new relays at once, which needs every permit back.
async fn assert_all_permits_free(bootproofd: &mut Bootproofd, client: &Sender, shim: SocketAddr) {
    while bootproofd.seen.try_recv().is_ok() {}
    bootproofd.mode.send_replace(Mode::Hold);
    let _held = post_all(client, shim, || Full::new(Bytes::from_static(b"n")).boxed());
    for _ in 0..RELAYS {
        bounded(bootproofd.seen.recv()).await.unwrap();
    }
}

/// Await `fut` on a paused clock, for at most three times `deadline`. The 100 ms
/// steps leave time for loopback I/O, as in `upstream_stall.rs`.
async fn paced<F: Future>(deadline: Duration, fut: F) -> F::Output {
    let start = Instant::now();
    let mut fut = std::pin::pin!(fut);
    loop {
        tokio::select! {
            biased;
            out = &mut fut => return out,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                assert!(start.elapsed() < deadline * 3, "nothing within 3 x {deadline:?}");
            }
        }
    }
}

/// The status and the text of a reply.
async fn text_of(response: Response<Incoming>) -> (StatusCode, String) {
    let status = response.status();
    let body = bounded(response.into_body().collect()).await.unwrap();
    (status, String::from_utf8(body.to_bytes().to_vec()).unwrap())
}

#[tokio::test]
async fn attestation_round_trips_through_the_relay() {
    let mut bootproofd = spawn_bootproofd(Mode::Reply).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let client = connect_h2(shim).await;

    let sent: Vec<u8> = (0..=255).collect();
    let body = Full::new(Bytes::from(sent.clone())).boxed();
    let path = "/attestation?nonce=1";
    let response = bounded(attest(&client, shim, "POST", path, body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let reply = bounded(response.into_body().collect()).await.unwrap();
    assert_eq!(reply.to_bytes().as_ref(), b"proof");

    let seen = bounded(bootproofd.seen.recv()).await.unwrap();
    assert!(
        seen.head.starts_with("POST /attestation?nonce=1 HTTP/1.1"),
        "{}",
        seen.head
    );
    assert_eq!(seen.content_lengths(), ["256"]);
    assert_eq!(seen.body, sent);
}

#[tokio::test]
async fn a_streamed_body_reaches_bootproofd_with_its_exact_length() {
    let mut bootproofd = spawn_bootproofd(Mode::Reply).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let client = connect_h2(shim).await;

    let frames = [Bytes::from_static(b"first "), Bytes::from_static(b"second")];
    let body = StreamBody::new(futures_util::stream::iter(
        frames.map(|data| Ok(Frame::data(data))),
    ));
    let response = bounded(attest(
        &client,
        shim,
        "POST",
        CAUTION_ATTESTATION,
        BodyExt::boxed(body),
    ))
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let seen = bounded(bootproofd.seen.recv()).await.unwrap();
    assert_eq!(seen.body, b"first second");
    assert_eq!(seen.content_lengths(), ["12"]);
}

#[tokio::test]
async fn an_empty_get_reaches_bootproofd_with_no_content_length() {
    let mut bootproofd = spawn_bootproofd(Mode::Reply).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let mut client = connect_h2(shim).await;

    assert_eq!(
        request_path(&mut client, shim, "GET", CAUTION_ATTESTATION).await,
        StatusCode::OK
    );
    let seen = bounded(bootproofd.seen.recv()).await.unwrap();
    assert!(seen.head.starts_with("GET /attestation HTTP/1.1"));
    assert!(seen.content_lengths().is_empty(), "{}", seen.head);
}

#[tokio::test]
async fn a_bootproofd_that_sends_no_response_head_is_cut_at_the_head_deadline() {
    let mut bootproofd = spawn_bootproofd(Mode::Hold).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let client = connect_h2(shim).await;

    let call = tokio::spawn(post(&client, shim));
    bounded(bootproofd.seen.recv()).await.unwrap();
    tokio::time::pause();
    let start = Instant::now();

    let response = paced(UPSTREAM_HEAD_TIMEOUT, call).await.unwrap();
    let (status, text) = text_of(response).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(text, "bootproofd response head timed out");
    paced(UPSTREAM_HEAD_TIMEOUT, bootproofd.eof.recv())
        .await
        .unwrap();
    assert!(
        start.elapsed() < ATTESTATION_CONN_TIMEOUT,
        "the head deadline closes the socket, before the connection deadline"
    );
    tokio::time::resume();
    assert_all_permits_free(&mut bootproofd, &client, shim).await;
}

/// Linux only: a full accept queue there drops the SYN, so the connect stalls.
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_bootproofd_whose_connect_stalls_is_cut_at_the_dial_deadline() {
    let full = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = full.local_addr().unwrap();
    let mut queued = Vec::new();
    while let Ok(stream) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        queued.push(stream);
        assert!(queued.len() < 1024, "the accept queue did not fill");
    }

    let shim = spawn_relay(addr).await;
    let client = connect_h2(shim).await;
    let start = Instant::now();
    let response = paced(DIAL_TIMEOUT, post(&client, shim)).await;
    let (status, text) = text_of(response).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(text, "bootproofd dial timed out");
    assert!(start.elapsed() < UPSTREAM_HEAD_TIMEOUT);
}

#[tokio::test]
async fn a_stalled_response_body_is_cut_and_its_permit_returns() {
    let mut bootproofd = spawn_bootproofd(Mode::Stall).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let client = connect_h2(shim).await;

    let mut bodies = Vec::new();
    for call in post_all(&client, shim, || {
        Full::new(Bytes::from_static(b"n")).boxed()
    }) {
        let response = bounded(call).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let first = bounded(body.frame()).await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap().as_ref(), b"proof");
        bodies.push(body);
    }
    tokio::time::pause();
    for _ in 0..RELAYS {
        paced(ATTESTATION_CONN_TIMEOUT, bootproofd.eof.recv())
            .await
            .unwrap();
    }
    tokio::time::resume();
    for mut body in bodies {
        let next = bounded(body.frame()).await;
        assert!(
            matches!(next, Some(Err(_))),
            "a cut reply ends with an error: got {next:?}"
        );
    }

    assert_all_permits_free(&mut bootproofd, &client, shim).await;
}

#[tokio::test]
async fn other_methods_and_grpc_requests_are_refused_before_the_dial() {
    let bootproofd = spawn_bootproofd(Mode::Reply).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let mut client = connect_h2(shim).await;

    let put = request_path(&mut client, shim, "PUT", CAUTION_ATTESTATION).await;
    assert_eq!(put, StatusCode::METHOD_NOT_ALLOWED);
    for content_type in ["application/grpc", "Application/Grpc+Proto"] {
        let grpc = Request::post(format!("http://{shim}{CAUTION_ATTESTATION}"))
            .header("content-type", content_type)
            .body(Full::new(Bytes::new()).boxed())
            .unwrap();
        let response = bounded(client.send_request(grpc)).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type}"
        );
    }
    assert_eq!(bootproofd.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_body_over_the_cap_is_refused_before_the_dial() {
    let mut bootproofd = spawn_bootproofd(Mode::Reply).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let client = connect_h2(shim).await;
    let send = |len: usize| {
        let body = Full::new(Bytes::from(vec![7u8; len])).boxed();
        bounded(attest(&client, shim, "POST", CAUTION_ATTESTATION, body))
    };

    let refused = send(BODY_CAP + 1).await;
    assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(bootproofd.connections.load(Ordering::SeqCst), 0);

    assert_eq!(send(BODY_CAP).await.status(), StatusCode::OK);
    let seen = bounded(bootproofd.seen.recv()).await.unwrap();
    assert_eq!(seen.body.len(), BODY_CAP);
}

#[tokio::test]
async fn stalled_bodies_hold_no_permit_and_time_out() {
    let bootproofd = spawn_bootproofd(Mode::Reply).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let client = connect_h2(shim).await;

    let stalled = post_all(&client, shim, || {
        let first = futures_util::stream::iter([Ok(Frame::data(Bytes::from_static(b"n")))]);
        BodyExt::boxed(StreamBody::new(
            first.chain(futures_util::stream::pending()),
        ))
    });
    // Time for every body to reach the shim, as in `stream_budget.rs`.
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_eq!(bounded(post(&client, shim)).await.status(), StatusCode::OK);
    assert!(
        stalled.iter().all(|call| !call.is_finished()),
        "request {} must be answered while the stalled bodies are open",
        RELAYS + 1
    );

    tokio::time::pause();
    for call in stalled {
        let response = paced(BODY_READ_TIMEOUT, call).await.unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    }
    assert_eq!(
        bootproofd.connections.load(Ordering::SeqCst),
        1,
        "a refused body leaves bootproofd with zero connections"
    );
}

#[tokio::test]
async fn a_request_over_the_relay_limit_is_refused_and_permits_return() {
    let mut bootproofd = spawn_bootproofd(Mode::Hold).await;
    let shim = spawn_relay(bootproofd.addr).await;
    let client = connect_h2(shim).await;

    let held = post_all(&client, shim, || {
        Full::new(Bytes::from_static(b"n")).boxed()
    });
    for _ in 0..RELAYS {
        bounded(bootproofd.seen.recv()).await.unwrap();
    }
    assert_eq!(
        bounded(post(&client, shim)).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(bootproofd.connections.load(Ordering::SeqCst), RELAYS);

    bootproofd.mode.send_replace(Mode::Reply);
    for call in held {
        assert_eq!(bounded(call).await.unwrap().status(), StatusCode::OK);
    }
    for _ in 0..RELAYS {
        bounded(bootproofd.eof.recv()).await.unwrap();
    }
    assert_all_permits_free(&mut bootproofd, &client, shim).await;
}
