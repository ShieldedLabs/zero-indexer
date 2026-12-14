//! The lane rules that the hub and the shim share: the lane budgets of one
//! flush, the ZIP 218 shielded cost of a transaction, and the proven-lane rule.
//!
//! These rules are a contract between the hub and every deployed shim. Third
//! parties run shims, so version skew is the normal state. The safety rule:
//! each shim budget is at most the hub budget for the same lane. Thus a hub
//! raise is safe when the hub updates first. A hub reduction needs every shim
//! updated first.
//!
//! ZIP 218 sets the JoinSplit weight to 2. From NU7 a block holds zero
//! JoinSplits, so the term is zero for every current transaction.
//!
//! The hub also applies an era gate and a sighash gate to the proven lane
//! (`prove_candidate` in `hub/src/admission.rs`). These gates need the
//! verifying keys and the sighasher, so they stay in the hub. Thus at an
//! upgrade boundary the shim's proven set can be larger than the hub's set.
//!
//! The constants equal the hub runtime caps while `BatchParams::flush_budget`
//! is [`FLUSH_BUDGET`] (`hub/src/main.rs:50` uses the default).
//! `BatchParams::validate` caps `flush_budget` at
//! `BLOCK_SHIELDED_BUDGET - RESERVE`, which is [`FLUSH_BUDGET`]. Thus a runtime
//! override can only lower the hub caps.
//!
//! Each side reads the counts off its own parsed `Transaction` and calls these
//! functions, so this crate needs no transaction parser.

/// The ZIP 218 shielded cost one block holds from NU7.
pub const BLOCK_SHIELDED_BUDGET: u32 = 330;

/// The shielded cost kept free in each block for traffic the hub does not
/// relay.
pub const RESERVE: u32 = 50;

/// The shielded cost one flush may carry: the block less the reserve.
pub const FLUSH_BUDGET: u32 = BLOCK_SHIELDED_BUDGET - RESERVE;

/// The Sapling spends and outputs one block holds from NU7 (ZIP 218,
/// `SAPLING_BLOCK_IO_LIMIT` in `zebra-consensus`'s `block.rs`).
pub const SAPLING_BLOCK_IO_LIMIT: u32 = 300;

// A flush of Sapling only must fit one block.
const _: () = assert!(FLUSH_BUDGET <= SAPLING_BLOCK_IO_LIMIT);

/// The share of [`FLUSH_BUDGET`] for the unverified lane. The proven and
/// transparent lanes share the rest. 64 covers the measured peak of
/// unverified Sapling and Orchard load per 60-block window (62, mainnet,
/// 13.5 days to height 3,589,999), mostly shielding into Sapling.
pub const UNVERIFIED_FLUSH_BUDGET: u32 = 64;

/// The share of [`FLUSH_BUDGET`] for the proven and transparent lanes: the
/// part that the unverified lane does not take.
pub const PROVEN_FLUSH_BUDGET: u32 = FLUSH_BUDGET - UNVERIFIED_FLUSH_BUDGET;

/// The counts of a transaction that its ZIP 218 shielded cost reads. Named
/// fields keep the five counts in order at each call site.
#[derive(Debug, Clone, Copy)]
pub struct ShieldedCounts {
    pub joinsplits: usize,
    pub sapling_spends: usize,
    pub sapling_outputs: usize,
    pub orchard_actions: usize,
    pub ironwood_actions: usize,
}

/// The ZIP 218 shielded cost of a transaction with these `counts`. A
/// JoinSplit costs two, the Sprout weight in zebra's global block budget.
/// Saturating, so a hostile count cannot wrap.
pub fn shielded_cost(counts: &ShieldedCounts) -> u32 {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    count(counts.sapling_spends)
        .saturating_add(count(counts.sapling_outputs))
        .saturating_add(count(counts.orchard_actions))
        .saturating_add(count(counts.ironwood_actions))
        // The hub refuses v4, and v5 and v6 carry no JoinSplits, so this is 0
        // on everything the hub admits. The weight stays because ZIP 218
        // counts 2.
        .saturating_add(count(counts.joinsplits).saturating_mul(2))
}

/// Whether a transaction can take the proven lane: no transparent inputs,
/// legacy or PQ, and a Sapling spend or an Orchard-protocol (Halo2) bundle.
/// An output-only Sapling proof needs no note, so it buys a proven slot only
/// next to a Halo2 bundle.
pub fn proven_eligible(transparent_inputs: bool, sapling_spends: bool, halo2: bool) -> bool {
    !transparent_inputs && (sapling_spends || halo2)
}

/// Whether a transaction of ZIP 218 shielded `cost` fits its lane in one
/// flush: [`PROVEN_FLUSH_BUDGET`] when it is `proven_eligible`, else
/// [`UNVERIFIED_FLUSH_BUDGET`].
pub fn fits_a_flush(cost: u32, proven_eligible: bool) -> bool {
    cost <= if proven_eligible {
        PROVEN_FLUSH_BUDGET
    } else {
        UNVERIFIED_FLUSH_BUDGET
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_lane_budgets_keep_their_values() {
        // A change here is a cross-version contract change. Each shim budget
        // must stay at most the hub budget for its lane: roll out a raise to
        // the hub first, and a reduction to every shim first.
        assert_eq!(
            (
                BLOCK_SHIELDED_BUDGET,
                RESERVE,
                FLUSH_BUDGET,
                UNVERIFIED_FLUSH_BUDGET,
                PROVEN_FLUSH_BUDGET
            ),
            (330, 50, 280, 64, 216)
        );
    }

    #[test]
    fn a_joinsplit_costs_two_and_the_cost_saturates() {
        let one_each = ShieldedCounts {
            joinsplits: 1,
            sapling_spends: 1,
            sapling_outputs: 1,
            orchard_actions: 1,
            ironwood_actions: 1,
        };
        assert_eq!(shielded_cost(&one_each), 6);
        let huge = ShieldedCounts {
            joinsplits: usize::MAX,
            sapling_spends: usize::MAX,
            sapling_outputs: usize::MAX,
            orchard_actions: usize::MAX,
            ironwood_actions: usize::MAX,
        };
        assert_eq!(shielded_cost(&huge), u32::MAX);
        let joinsplits_only = ShieldedCounts {
            joinsplits: usize::MAX,
            sapling_spends: 0,
            sapling_outputs: 0,
            orchard_actions: 0,
            ironwood_actions: 0,
        };
        assert_eq!(shielded_cost(&joinsplits_only), u32::MAX);
    }

    #[test]
    fn the_proven_lane_needs_no_transparent_input_and_a_spend_or_halo2() {
        // (transparent_inputs, sapling_spends, halo2) => proven_eligible
        let table = [
            ((false, false, false), false),
            ((false, false, true), true),
            ((false, true, false), true),
            ((false, true, true), true),
            ((true, false, false), false),
            ((true, false, true), false),
            ((true, true, false), false),
            ((true, true, true), false),
        ];
        for ((transparent_inputs, sapling_spends, halo2), want) in table {
            assert_eq!(
                proven_eligible(transparent_inputs, sapling_spends, halo2),
                want,
                "{transparent_inputs} {sapling_spends} {halo2}"
            );
        }
    }

    #[test]
    fn a_transaction_too_large_for_its_lane_does_not_fit() {
        assert!(fits_a_flush(PROVEN_FLUSH_BUDGET, true));
        assert!(!fits_a_flush(PROVEN_FLUSH_BUDGET + 1, true));
        assert!(fits_a_flush(UNVERIFIED_FLUSH_BUDGET, false));
        assert!(!fits_a_flush(UNVERIFIED_FLUSH_BUDGET + 1, false));
    }
}
