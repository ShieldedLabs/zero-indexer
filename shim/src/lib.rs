//! zero-indexer-shim (ZIS): a transparent reverse proxy for the light-wallet
//! indexer API.
//!
//! An operator puts the shim in front of their existing lightwalletd or Zaino.
//! Every CompactTxStreamer method, stream, and gRPC trailer is forwarded to the
//! backing indexer unchanged, with two exceptions. `SendTransaction` is decoded
//! and classified by [`classify`]: with a hub configured, a V5, V6 or V7 transaction
//! with Orchard actions, with Sapling data that fits its hub lane, or that only
//! spends transparent outputs (legacy or post-quantum) and fits the hub frame
//! (`MAX_NYM_TX_BYTES`) goes to the hub. A transparent-only spend too large for
//! the frame passes through to the backing indexer. A marked V1 to V4 transaction is refused; an unmarked one is forwarded. With no hub, parsed verdicts are forwarded. `GetTransaction` goes to the hub when one is configured. Ironwood-only transactions are ordinary commerce and pass through.
//! configured. Ironwood-only transactions are ordinary commerce and pass through.
//!
//! Layering, smallest and highest-stakes first:
//!
//! * [`classify`] is a pure function from raw transaction bytes to a verdict.
//!   No I/O, no state, no config. This is the part to audit line by line.
//! * [`intercept`] unwraps one buffered unary `SendTransaction` body down to
//!   those bytes (gRPC framing, then protobuf), logs the verdict, and diverts,
//!   refuses, or replays the original bytes upstream.
//! * [`proxy`] is the h2c reverse proxy: everything else is opaque and is
//!   relayed frame for frame, trailers included.
//! * [`config`] is the command line and environment configuration.
//!
//! * [`tls`] terminates the wallet-facing link (ACME, key born in the enclave)
//!   and originates the backend link (WebPKI). Both are optional: with no TLS
//!   configured the shim serves plaintext h2c, which is what the tests and a
//!   local demo use.
//!
//! Diversion runs through the hub client ([`hub`]), over clearnet HTTP or, with
//! the `mixnet-driver` feature, over Nym ([`nym`]). A marked `SendTransaction`
//! is submitted to the hub, and a wallet's follow-up `GetTransaction` is looked
//! up on the hub too, so the operator's indexer sees neither. The shim keeps NO
//! per-migration state of its own: it recognises nothing about what it
//! diverted, which is what makes it safe to restart or run more than one
//! instance. STEVE is out of scope. The enclave build is in `deploy/caution/`.
//!
//! The crate is a library with a thin binary wrapper so tests can bind
//! ephemeral ports and drive the proxy in-process.

#![forbid(unsafe_code)]

pub mod classify;
pub mod config;
pub mod hub;
pub mod intercept;
pub mod nym;
/// The mixnet driver that owns the nym-sdk client (M5). Behind `mixnet-driver`
/// so the default clearnet build carries neither the driver nor the SDK.
#[cfg(feature = "mixnet-driver")]
pub mod nym_driver;
pub mod proxy;
pub mod tls;
pub mod wire;

/// Boxed error type shared by the proxy paths.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub use proxy::{serve, serve_with_shutdown, CautionRelay};
