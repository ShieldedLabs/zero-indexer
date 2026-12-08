//! A full flush fits the indexer's receive pool.
//!
//! The hub dials a connection for each call, and Zinder counts each connection
//! as a client. At a full pool, Zinder evicts a request with `UNAVAILABLE`, and
//! the flush puts that entry back for the next flush, apart from its batch.
//! This test publishes one full transparent batch to a mock with Zinder's pool
//! size, less the slots that the hub's own lookups and other wallets may hold
//! during a flush. The mock refuses every call past that size.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use zero_indexer_hub::chain::{ChainClient, Publish};
use zero_indexer_hub::queue::TRANSPARENT_LANE_ENTRIES;

/// Slots of Zinder's pool that a flush leaves to other requests.
const HEADROOM: usize = 8;

#[tokio::test]
async fn a_full_batch_leaves_headroom_in_zinders_receive_pool() {
    let peak = Arc::new(AtomicUsize::new(0));
    let refused = Arc::new(AtomicUsize::new(0));
    let addr = common::spawn_receive_limited_indexer(
        common::ZINDER_RECEIVE_SLOTS - HEADROOM,
        Duration::from_millis(20),
        peak.clone(),
        refused.clone(),
    )
    .await;
    let chain = ChainClient::new(vec![addr], None).unwrap();

    let txs: Vec<Vec<u8>> = (0..TRANSPARENT_LANE_ENTRIES)
        .map(|i| vec![u8::try_from(i).unwrap(); 64])
        .collect();
    let outcomes = chain.broadcast_batch(&txs).await;

    assert_eq!(
        refused.load(Ordering::SeqCst),
        0,
        "calls that arrived at a full receive pool"
    );
    for (i, outcome) in outcomes.iter().enumerate() {
        assert!(
            matches!(outcome, Publish::Accepted { .. }),
            "member {i}: {outcome:?}"
        );
    }
    assert!(
        peak.load(Ordering::SeqCst) > 1,
        "the batch is published concurrently"
    );
}
