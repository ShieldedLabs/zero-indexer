//! An indexer reply sent in small DATA frames costs the hub a bounded amount
//! of memory, whatever the frame count.
//!
//! The mock answers any call with a set body in DATA frames of a set size (or
//! a flood of empty DATA frames). It runs on its own single-threaded runtime
//! with allocations excluded from the global counter, so the measured peak
//! reflects only the hub's heap.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use zero_indexer_hub::chain::{ChainClient, Publish, TxLookup};
use zero_indexer_hub::spent::SYNC_CHUNK_BLOCKS;
use zero_indexer_proto::compact_formats::CompactBlock;
use zero_indexer_proto::service::{PoolType, RawTransaction, SendResponse};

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
/// The size of the largest mined transaction, about one full block.
const TRANSACTION_BYTES: usize = 2_000_000;
const EMPTY_FRAME_FLOOD: usize = 200_000;
/// How long a reply in 1-byte frames may stay unread. The hub ends the
/// connection long before; without its bound, the test fails after this.
const UNREAD_LIMIT: Duration = Duration::from_secs(30);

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

/// One gRPC message: the 5-byte prefix, then the encoded message.
fn framed(message: &impl Message) -> Vec<u8> {
    let payload = message.encode_to_vec();
    let mut framed = vec![0];
    framed.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&payload);
    framed
}

/// Spawn the mock on its own single-threaded runtime (excluded from the
/// allocator counter), run one `call` against it, shut the mock down, and
/// return the outcome and the hub-only peak heap over the start.
///
/// h2 charges a 1-byte frame only while it is unread, so a hub that keeps up
/// with the mock reads the whole reply. With `chunk == 1` the call is therefore
/// not polled from the start of the reply until the connection ends: the
/// frames pile up, and every run measures the most that the hub holds. Empty
/// frames need no such pause, because h2 counts them whether read or not.
async fn peak_of<T>(
    body: Vec<u8>,
    chunk: usize,
    call: impl AsyncFnOnce(&ChainClient, SocketAddr) -> T,
) -> (T, usize) {
    let framed = Bytes::from(body);
    let (addr_tx, addr_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let reply_started = Arc::new(Notify::new());
    let connection_ended = Arc::new(Notify::new());
    let (started, ended) = (reply_started.clone(), connection_ended.clone());

    let mock_thread = std::thread::spawn(move || {
        IN_MOCK.with(|flag| flag.set(true));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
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
                        let (started, ended) = (started.clone(), ended.clone());
                        tokio::spawn(async move {
                            let _ = http2::Builder::new(TokioExecutor::new())
                                .serve_connection(
                                    TokioIo::new(stream),
                                    service_fn(move |req: Request<Incoming>| {
                                        let framed = framed.clone();
                                        let started = started.clone();
                                        async move {
                                            let _ = req.into_body().collect().await;
                                            started.notify_one();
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
                            ended.notify_one();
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
    let outcome = {
        let mut call = pin!(call(&chain, addr));
        if chunk == 1 {
            tokio::select! {
                biased;
                () = reply_started.notified() => {}
                _ = &mut call => panic!("the call ended before its reply started"),
            }
            let _ = tokio::time::timeout(UNREAD_LIMIT, connection_ended.notified()).await;
        }
        call.await
    };
    let over = PEAK.load(Ordering::Relaxed).saturating_sub(base);

    let _ = stop_tx.send(());
    mock_thread.join().unwrap();
    (outcome, over)
}

/// One `broadcast` answered by a 300 KB `SendResponse`.
async fn broadcast_in_frames_of(chunk: usize) -> (String, usize) {
    let reply = framed(&SendResponse {
        error_code: -26,
        error_message: "x".repeat(MESSAGE_BYTES),
    });
    let (outcome, over) = peak_of(reply, chunk, async |chain, _| {
        chain.broadcast(&[0; 64]).await
    })
    .await;
    match outcome {
        Publish::Retryable { reason } => (reason, over),
        other => panic!("{other:?}"),
    }
}

/// The hub-only peak heap of a call with the default receive window. Measured:
/// 57 KiB, 428 KiB and 946 KiB for the three cases below.
const BROADCAST_PEAK: usize = 3 << 19;

/// The same for `GetBlockRangeNullifiers` and `GetTransaction`, which have a
/// larger window. Measured: up to 4.4 MiB.
const LARGE_REPLY_PEAK: usize = 8 << 20;

/// The same for a 100-byte reply on the larger window: the window itself is
/// not reserved. Measured: 57 KiB.
const SMALL_REPLY_PEAK: usize = 256 << 10;

/// The same for a reply of the 4 MiB limit, which the lookup copies once.
/// Measured: 8.1 MiB, or 12.1 MiB if the buffer may grow past the limit.
const FULL_REPLY_PEAK: usize = 10 << 20;

/// One test, because the allocation counter is shared by the whole process.
#[tokio::test]
async fn a_reply_in_small_frames_has_a_bounded_heap_cost() {
    let small = framed(&RawTransaction {
        data: vec![7; 100].into(),
        height: 1,
    });
    let (found, over) = peak_of(small, 16_384, async |chain, _| {
        chain.get_transaction(&[0; 32]).await
    })
    .await;
    assert!(matches!(found, Ok(TxLookup::Found { .. })));
    assert!(over < SMALL_REPLY_PEAK, "small: {} KiB", over >> 10);

    // Empty frames, then 1-byte frames: h2 ends the connection once it has too
    // many empty frames, or too many 1-byte frames unread, so this is no
    // timeout.
    for chunk in [0, 1] {
        let (reason, over) = broadcast_in_frames_of(chunk).await;
        assert!(over < BROADCAST_PEAK, "{chunk}: {} KiB", over >> 10);
        assert!(!reason.contains("call budget"), "{chunk}: {reason}");
        assert_ne!(reason, "unrecognised node response", "{chunk}");
    }

    // 256-byte frames, at h2's small-frame threshold: the whole reply is read
    // and classified.
    let (reason, over) = broadcast_in_frames_of(256).await;
    assert_eq!(reason, "unrecognised node response");
    assert!(over < BROADCAST_PEAK, "256: {} KiB", over >> 10);

    // A healthy indexer's reply: a full chunk of blocks with no shielded spend,
    // one small frame per block, sent faster than the hub reads it.
    const START: u32 = 3_500_000;
    let end = START + SYNC_CHUNK_BLOCKS - 1;
    let blocks: Vec<Vec<u8>> = (START..=end)
        .map(|height| {
            framed(&CompactBlock {
                height: u64::from(height),
                hash: vec![1; 32],
                prev_hash: vec![2; 32],
                time: 1_800_000_000,
                ..Default::default()
            })
        })
        .collect();
    let nullifiers_in_frames_of = |chunk| {
        peak_of(blocks.concat(), chunk, async |chain, addr| {
            chain
                .nullifiers(addr, START, end, &[PoolType::Orchard])
                .await
        })
    };
    let (read, over) = nullifiers_in_frames_of(blocks[0].len()).await;
    assert_eq!(read.unwrap().len(), blocks.len());
    assert!(over < LARGE_REPLY_PEAK, "blocks: {} KiB", over >> 10);

    for chunk in [0, 1] {
        let (read, over) = nullifiers_in_frames_of(chunk).await;
        assert!(over < LARGE_REPLY_PEAK, "{chunk}: {} KiB", over >> 10);
        let reason = read.unwrap_err().to_string();
        assert!(!reason.contains("call budget"), "{chunk}: {reason}");
    }

    // A reply of exactly the limit. Doubling from 16,383 bytes lands just below
    // it, so the last frame makes the buffer grow once more.
    let full = framed(&RawTransaction {
        data: vec![7; (4 << 20) - 10].into(),
        height: 0,
    });
    assert_eq!(full.len(), 4 << 20);
    let (found, over) = peak_of(full, 16_383, async |chain, _| {
        chain.get_transaction(&[0; 32]).await
    })
    .await;
    assert!(matches!(found, Ok(TxLookup::Found { .. })));
    assert!(over < FULL_REPLY_PEAK, "full: {} KiB", over >> 10);

    // A mined transaction of the largest size, then the same hostile frames.
    let transaction = framed(&RawTransaction {
        data: vec![7; TRANSACTION_BYTES].into(),
        height: 1,
    });
    let lookup_in_frames_of = |chunk| {
        peak_of(transaction.clone(), chunk, async |chain, _| {
            chain.get_transaction(&[0; 32]).await
        })
    };
    for chunk in [256, 16_384] {
        let (found, over) = lookup_in_frames_of(chunk).await;
        let Ok(TxLookup::Found { data, .. }) = found else {
            panic!("{chunk}: the transaction was not read");
        };
        assert_eq!(data.len(), TRANSACTION_BYTES, "{chunk}");
        assert!(over < LARGE_REPLY_PEAK, "{chunk}: {} KiB", over >> 10);
    }
    for chunk in [0, 1] {
        let (found, over) = lookup_in_frames_of(chunk).await;
        assert!(over < LARGE_REPLY_PEAK, "{chunk}: {} KiB", over >> 10);
        let Err(err) = found else {
            panic!("{chunk}: hostile frames were read");
        };
        let reason = err.to_string();
        assert!(!reason.contains("call budget"), "{chunk}: {reason}");
    }
}
