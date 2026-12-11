//! An indexer reply sent in 1-byte DATA frames costs the hub a bounded
//! amount of memory, whatever the frame count.
//!
//! The mock answers `SendTransaction` with a 3 MB `SendResponse`, one byte
//! per DATA frame. A counting allocator records the peak of live heap bytes
//! during the call.

use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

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

const MESSAGE_BYTES: usize = 3_000_000;

/// A gRPC body sent one byte per DATA frame, then `grpc-status: 0`.
struct OneByteFrames {
    body: Bytes,
    sent: usize,
}

impl Body for OneByteFrames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let at = self.sent;
        if at < self.body.len() {
            self.sent += 1;
            return Poll::Ready(Some(Ok(Frame::data(self.body.slice(at..at + 1)))));
        }
        if at == self.body.len() {
            self.sent += 1;
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

#[tokio::test]
async fn a_reply_in_one_byte_frames_has_a_bounded_heap_cost() {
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
                                        .body(OneByteFrames {
                                            body: framed,
                                            sent: 0,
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
    let outcome = chain.broadcast(&[0; 64]).await;
    let over = PEAK.load(Ordering::Relaxed).saturating_sub(base);

    assert!(
        !matches!(outcome, Publish::Retryable { ref reason } if reason.contains("size")),
        "{outcome:?}"
    );
    // The count includes the mock's copies of the reply and both h2 windows.
    // It stays near 43 MiB for any reply size up to the limit. Before the
    // receive windows and the copy, a 3 MB reply took about 400 MiB.
    assert!(over < 64 << 20, "peak heap over base: {} MiB", over >> 20);
}
