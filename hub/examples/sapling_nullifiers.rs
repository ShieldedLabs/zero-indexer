//! Build the pinned Sapling nullifier file from one indexer.
//!
//! The file holds the Sapling spend nullifiers from Sapling activation to
//! `sync_from(network) - 1`, in the form `spent::encode_pinned` writes. The
//! hub reads the blocks from `sync_from` itself. Run it against two
//! independent indexers and compare the SHA-256 values.
//!
//! Dial a literal IP and verify the TLS name, as the enclave does:
//!   cargo run --release --example sapling_nullifiers -- \
//!     --indexer 1.2.3.4:443 --tls zec.rocks --out sapling-nullifiers.bin
//!
//! `--from` and `--to` set a shorter range, for a test run only.

use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::Parser;
use sha2::{Digest, Sha256};
use zebra_chain::parameters::constants::activation_heights;
use zero_indexer_hub::chain::ChainClient;
use zero_indexer_hub::config::Network;
use zero_indexer_hub::spent::{encode_pinned, sync_from, SYNC_CHUNK_BLOCKS};
use zero_indexer_hub::tls::IndexerTls;
use zero_indexer_proto::service::PoolType;

/// Interval between two progress lines.
const PROGRESS: Duration = Duration::from_secs(30);

/// Failed reads in a row at a chunk of 1 block before the run stops.
const MAX_FAILS_AT_ONE: u32 = 5;

/// Halve the chunk after a failed read, or double it after one that succeeded,
/// within `1..=SYNC_CHUNK_BLOCKS`. The hub's `Scan::adapt_chunk` does the same.
fn next_chunk(chunk: u32, read_ok: bool) -> u32 {
    if read_ok {
        chunk.saturating_mul(2).min(SYNC_CHUNK_BLOCKS)
    } else {
        (chunk / 2).max(1)
    }
}

#[derive(Parser)]
struct Args {
    /// The indexer, as a literal `ip:port`.
    #[arg(long)]
    indexer: SocketAddr,
    /// The TLS name to verify. Plaintext h2c when absent.
    #[arg(long)]
    tls: Option<String>,
    #[arg(long, value_enum, default_value_t = Network::Mainnet)]
    network: Network,
    #[arg(long, default_value = "sapling-nullifiers.bin")]
    out: PathBuf,
    /// First height. Test runs only: the pinned file starts at Sapling activation.
    #[arg(long)]
    from: Option<u32>,
    /// Last height, included. Test runs only: the pinned file ends at `sync_from - 1`.
    #[arg(long)]
    to: Option<u32>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let args = Args::parse();
    let sapling = match args.network {
        Network::Mainnet => activation_heights::mainnet::SAPLING.0,
        Network::Testnet => activation_heights::testnet::SAPLING.0,
        Network::Regtest => return Err("regtest has no pinned file".into()),
    };
    let last = sync_from(args.network) - 1;
    let from = args.from.unwrap_or(sapling);
    let to = args.to.unwrap_or(last);
    if from > to {
        return Err(format!("empty range {from}..={to}").into());
    }
    let tls = args.tls.as_deref().map(IndexerTls::new).transpose()?;
    let client = ChainClient::new(vec![args.indexer], tls)?;

    let started = Instant::now();
    let mut reported = started;
    let mut nullifiers: Vec<[u8; 32]> = Vec::new();
    let mut chunk = SYNC_CHUNK_BLOCKS;
    let mut fails_at_one = 0;
    let mut start = from;
    let mut read_to = None;
    while start <= to {
        let end = start.saturating_add(chunk - 1).min(to);
        match client
            .nullifiers(args.indexer, start, end, &[PoolType::Sapling])
            .await
        {
            Ok(blocks) => {
                nullifiers.extend(blocks.into_iter().flat_map(|(_, h)| h.shielded));
                read_to = Some(end);
                if end == to {
                    break;
                }
                start = end + 1;
                fails_at_one = 0;
                chunk = next_chunk(chunk, true);
            }
            Err(err) => {
                if chunk == 1 {
                    fails_at_one += 1;
                    if fails_at_one >= MAX_FAILS_AT_ONE {
                        return Err(format!("read of block {start} failed: {err}").into());
                    }
                }
                chunk = next_chunk(chunk, false);
                eprintln!("read {start}..={end} failed ({err}); next chunk {chunk}");
            }
        }
        if reported.elapsed() >= PROGRESS {
            reported = Instant::now();
            eprintln!(
                "height {} of {to}, {} nullifiers, {:?}",
                start.saturating_sub(1),
                nullifiers.len(),
                started.elapsed()
            );
        }
    }

    let read = nullifiers.len();
    let bytes = encode_pinned(nullifiers);
    std::fs::write(&args.out, &bytes)?;
    println!("indexer {} ({:?})", args.indexer, args.tls);
    println!(
        "first height {from}, last height {}",
        read_to.unwrap_or(from)
    );
    println!("read {read} nullifiers, wrote {} entries", bytes.len() / 16);
    println!("elapsed {:?}", started.elapsed());
    println!("sha256 {}", hex::encode(Sha256::digest(&bytes)));
    println!("out {}", args.out.display());
    if args.from.is_none() && args.to.is_none() {
        assert_eq!(read_to, Some(last), "the last read ends at sync_from - 1");
    } else {
        println!("TEST RANGE: this partial file is for a test only");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chunk_returns_to_full_size_after_failed_reads() {
        let mut chunk = SYNC_CHUNK_BLOCKS;
        for _ in 0..32 {
            chunk = next_chunk(chunk, false);
        }
        assert_eq!(chunk, 1);
        for _ in 0..32 {
            chunk = next_chunk(chunk, true);
        }
        assert_eq!(chunk, SYNC_CHUNK_BLOCKS);
    }
}
