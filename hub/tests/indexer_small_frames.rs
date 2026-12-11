//! An indexer reply sent in small DATA frames costs the hub a bounded amount
//! of memory, whatever the frame count.
//!
//! The mock answers `SendTransaction` with a 300 KB `SendResponse` in DATA
//! frames of a set size (or a flood of empty DATA frames). It runs on its own
//! single-threaded runtime with allocations excluded from the global counter,
//! so the measured peak reflects only the hub's heap.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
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

thread_local! {
    static IN_MOCK: Cell<bool> = const { Cell::new(false) };
}

fn in_mock() -> bool {
    IN_MOCK.try_with(Cell::get).unwrap_or(false)
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards the caller's layout to the system allocator.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && !in_mock() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !in_mock() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        // SAFETY: `ptr` came from `alloc` above with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const MESSAGE_BYTES: usize = 300_000;
const EMPTY_FRAME_FLOOD: usize = 200_000;

/// A gRPC body sent `chunk` bytes per DATA frame (or `EMPTY_FRAME_FLOOD`
/// 0-byte DATA frames when `chunk == 0`), then `grpc-status: 0`.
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
        if self.chunk == 0 {
            if self.sent < EMPTY_FRAME_FLOOD {
                self.sent += 1;
                return Poll::Ready(Some(Ok(Frame::data(Bytes::new()))));
            }
        } else if self.sent < self.body.len() {
            let at = self.sent;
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

/// Spawn the mock on its own single-threaded runtime (excluded from the
/// allocator counter), run one `broadcast`, shut the mock down, and return
/// the outcome, elapsed time, and hub-only peak heap over the start.
async fn broadcast_in_frames_of(chunk: usize) -> (Publish, Duration, usize) {
    let (addr_tx, addr_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let mock_thread = std::thread::spawn(move || {
        IN_MOCK.with(|flag| flag.set(true));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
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
            addr_tx.send(addr).unwrap();

            let mut stop_rx = stop_rx;
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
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
                }
            }
        });
    });

    let addr = addr_rx.recv().unwrap();
    let chain = ChainClient::new(vec![addr], None).unwrap();
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let started = Instant::now();
    let outcome = chain.broadcast(&[0; 64]).await;
    let over = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    let took = started.elapsed();

    let _ = stop_tx.send(());
    mock_thread.join().unwrap();
    (outcome, took, over)
}

/// Hub-only peak heap bound. With the mock excluded from the allocator
/// counter, all three cases stay under 1 MiB.
const PEAK_BOUND: usize = 4 << 20;

#[tokio::test]
async fn a_reply_in_small_frames_has_a_bounded_heap_cost() {
    // 0-byte frames: h2 0.4.21 rejects an empty-DATA-frame flood rather than
    // letting uncharged frames accumulate.
    let (outcome, took, over) = broadcast_in_frames_of(0).await;
    assert!(
        matches!(outcome, Publish::Retryable { .. }) && took < Duration::from_secs(5),
        "{outcome:?} after {took:?}"
    );
    assert!(over < PEAK_BOUND, "0-byte frames: {} KiB", over >> 10);

    // 1-byte frames: h2 ends the connection once too many small frames wait
    // unread, well inside the call budget.
    let (outcome, took, over) = broadcast_in_frames_of(1).await;
    assert!(
        matches!(outcome, Publish::Retryable { .. }) && took < Duration::from_secs(5),
        "{outcome:?} after {took:?}"
    );
    assert!(over < PEAK_BOUND, "1-byte frames: {} KiB", over >> 10);

    // 256-byte frames, at h2's small-frame threshold: the whole reply is read
    // and classified, so this is no timeout and no cut.
    let (outcome, took, over) = broadcast_in_frames_of(256).await;
    assert!(
        matches!(outcome, Publish::Retryable { ref reason } if reason == "unrecognised node response"),
        "{outcome:?} after {took:?}"
    );
    assert!(over < PEAK_BOUND, "256-byte frames: {} KiB", over >> 10);
}
