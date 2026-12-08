//! A hung endpoint does not spread a batch across blocks.
//!
//! A flush publishes its batch in windows of `MAX_PUBLISHES_IN_FLIGHT`. If the
//! endpoints share one window, a hung endpoint holds every window for the full
//! call timeout, and a healthy endpoint receives a 112-member batch over about
//! 40 s, past a 25 s block. This test publishes one full transparent batch to
//! a healthy mock and a hanging one, and requires the healthy mock to receive
//! the whole batch well inside one call timeout.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use zero_indexer_hub::chain::ChainClient;
use zero_indexer_hub::queue::TRANSPARENT_LANE_ENTRIES;

/// Well under the hub's 10 s call timeout, so one held window fails the test.
const DEADLINE: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_hung_endpoint_does_not_hold_the_healthy_endpoints_windows() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let healthy = common::spawn_mock_indexer(0, "", seen.clone()).await;
    let hung = common::spawn_hanging_indexer().await;
    let chain = Arc::new(ChainClient::new(vec![healthy, hung], None).unwrap());

    let txs: Vec<Vec<u8>> = (0..TRANSPARENT_LANE_ENTRIES)
        .map(|i| vec![u8::try_from(i).unwrap(); 64])
        .collect();
    let flush = tokio::spawn({
        let chain = chain.clone();
        async move { chain.broadcast_batch(&txs).await }
    });

    let all_seen = async {
        while seen.lock().unwrap().len() < TRANSPARENT_LANE_ENTRIES {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let reached = tokio::time::timeout(DEADLINE, all_seen).await;
    flush.abort();

    assert!(
        reached.is_ok(),
        "the healthy endpoint received {} of {} members within {DEADLINE:?}",
        seen.lock().unwrap().len(),
        TRANSPARENT_LANE_ENTRIES
    );
}
