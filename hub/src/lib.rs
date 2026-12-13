//! zero-indexer-hub (ZIH): broadcasts diverted migration transactions.
//!
//! Shims divert Orchard- and Sapling-touching transactions here instead of handing them to
//! their operator's indexer, so the operator's indexer never sees a migration's
//! contents. That is **content privacy**, and it is the first of two properties.
//!
//! The second is the **batch**. A submission is not broadcast on arrival: it is
//! queued and published at the next cadence boundary, simultaneously with
//! everything else admitted in that window and in an order nobody can predict.
//! The batch IS the anonymity set, which is why the queue and the flush were
//! reviewed adversarially (`REVIEW.md`) before being written.
//!
//! **The honest bound on that claim, which must be stated wherever the claim
//! is.** At the measured mainnet rate of 0.77 Orchard-touching transactions per
//! block and realistic launch adoption of one to a few operators, the modal
//! published batch is 0 or 1. For a size-1 batch the anonymity set is the
//! transaction itself, and the shuffle, the simultaneous publish, Nym and the
//! enclave are all irrelevant to it. The property is real but conditional on
//! adoption, and there is no fix at v1: holding for a bigger batch needs a
//! window the wallet expiry does not permit, decoys cannot cover the class that
//! matters, and refusing to publish routes the transaction somewhere worse. The
//! hub therefore measures and exports its achieved batch size rather than
//! asserting the property.
//!
//! Layering:
//!
//! * [`chain`] is the connection to the network, through an indexer: tip in,
//!   transactions out.
//! * [`tls`] verifies that connection, which an enclave deployment requires.
//! * [`config`] is the command-line and environment surface.
//! * [`admission`] reads a submission: its lane, and whether its proofs verify.
//! * [`queue`] holds admitted migrations, and decides what is admitted at all.
//! * [`batcher`] drives the flush cadence and owns the hub's view of the tip.
//! * [`tip_guard`] bounds which mainnet heights that view may adopt.
//! * [`server`] is the inbound serving path: receive a migration, admit it.
//! * [`spent`] holds the Orchard and Sapling nullifiers the chain has revealed.

// Kani builds allow one unsafe item, the `RandomState` stub in `kani_stubs`.
// Every other build forbids unsafe code.
#![cfg_attr(not(kani), forbid(unsafe_code))]
#![cfg_attr(kani, deny(unsafe_code))]

pub mod admission;
pub mod batcher;
pub mod chain;
pub mod config;
pub mod nym;
/// The mixnet driver that owns the nym-sdk client (M5). Behind `mixnet-driver`
/// so the default clearnet build carries neither the driver nor the SDK.
#[cfg(feature = "mixnet-driver")]
pub mod nym_driver;
pub mod queue;
pub mod server;
pub mod spent;
pub mod tip_guard;
pub mod tls;
pub mod wire;

/// Stubs for the Kani proof harnesses in the `kani_proofs` modules. A harness
/// that names one runs under `cargo kani --lib -Z stubbing`.
#[cfg(kani)]
pub(crate) mod kani_stubs {
    /// `RandomState::new` with fixed keys. The real one reads the OS random
    /// source through a foreign call that Kani does not model. No harness
    /// depends on the keys.
    #[allow(unsafe_code)]
    pub(crate) fn fixed_random_state() -> std::hash::RandomState {
        // SAFETY: `RandomState` is two `u64` keys, and every bit pattern of
        // two `u64` values is a valid pair of keys.
        unsafe { std::mem::transmute::<[u64; 2], std::hash::RandomState>([0, 0]) }
    }
}

/// Boxed error type shared across the hub.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
