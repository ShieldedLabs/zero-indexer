//! An indexer reply sent in small DATA frames costs the hub a bounded amount
//! of memory, whatever the frame count.
//!
//! The mock answers `SendTransaction` with a 300 KB `SendResponse` in DATA
//! frames of a set size. A counting allocator records the peak of live heap
//! bytes during the call.

use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tokio::net::TcpListener;
use zero_indexer_hub::chain::{ChainClient, Publish};
use zero_indexer_proto::service::SendResponse;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards the caller's layout to the system allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `ptr` came from `alloc` above with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const MESSAGE_BYTES: usize = 300_000;

/// A gRPC body sent `chunk` bytes per DATA frame, then `grpc-status: 0`.
struct SmallFrames {
    body: Bytes,
    chunk: usize,
    sent: usize,
    trailers_sent: bool,
}

impl Body for SmallFrames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let at = self.sent;
        if at < self.body.len() {
            let end = (at + self.chunk).min(self.body.len());
            self.sent = end;
            return Poll::Ready(Some(Ok(Frame::data(self.body.slice(at..end)))));
        }
        if !self.trailers_sent {
            self.trailers_sent = true;
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

/// Spawn the mock, run one `broadcast`, and return the outcome, the time it
/// took and the peak heap over the start.
async fn broadcast_in_frames_of(chunk: usize) -> (Publish, Duration, usize) {
    let payload = SendResponse {
        error_code: -26,
        error_message: "x".repeat(MESSAGE_BYTES),
    }
    .encode_to_vec();
    let mut framed = vec![0];
    framed.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&payload);
    let framed = Bytes::from(framed);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let framed = framed.clone();
            tokio::spawn(async move {
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
                            let framed = framed.clone();
                            async move {
                                let _ = req.into_body().collect().await;
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .header("content-type", "application/grpc")
                                        .body(SmallFrames {
                                            body: framed,
                                            chunk,
                                            sent: 0,
                                            trailers_sent: false,
                                        })
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    let chain = ChainClient::new(vec![addr], None).unwrap();
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let started = Instant::now();
    let outcome = chain.broadcast(&[0; 64]).await;
    let over = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    (outcome, started.elapsed(), over)
}

/// The peak includes the mock's own copies of the reply and its send queue.
/// Before the bounded read, 1-byte frames took about 234 MiB here.
const PEAK_BOUND: usize = 64 << 20;

#[tokio::test]
async fn a_reply_in_small_frames_has_a_bounded_heap_cost() {
    // 1-byte frames: h2 ends the connection once too many small frames wait
    // unread, well inside the call budget.
    let (outcome, took, over) = broadcast_in_frames_of(1).await;
    assert!(
        matches!(outcome, Publish::Retryable { .. }) && took < Duration::from_secs(5),
        "{outcome:?} after {took:?}"
    );
    assert!(over < PEAK_BOUND, "1-byte frames: {} MiB", over >> 20);

    // 256-byte frames, at h2's small-frame threshold: the whole reply is read
    // and classified, so this is no timeout and no cut.
    let (outcome, took, over) = broadcast_in_frames_of(256).await;
    assert!(
        matches!(outcome, Publish::Retryable { ref reason } if reason == "unrecognised node response"),
        "{outcome:?} after {took:?}"
    );
    assert!(over < PEAK_BOUND, "256-byte frames: {} MiB", over >> 20);
}
