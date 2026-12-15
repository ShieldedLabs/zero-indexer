//! The turnstile classifier: a pure function from raw transaction bytes to a verdict.
//!
//! What it detects is ORCHARD ACTIVITY: a transaction that carries any Orchard
//! actions at all. Not an exit, not a direction, not an amount. Presence. A
//! second arm, below, catches the transparent-only spend that follows an
//! Orchard-funded TEX payment. A third arm catches SAPLING ACTIVITY in the same
//! form.
//!
//! This is Zooko's ruling on the classifier's scope, in his words: any
//! transaction that has any Orchard actions in it is (a) potentially
//! security-sensitive, because it could leak information the user did not want
//! to disclose, and (b) probably time-insensitive, because people and their
//! tools are already used to the idea that doing anything with Orchard funds
//! might take longer than normal. So the safe default is to divert every one of
//! them to the batching system, regardless of whether `orchard_value_balance`
//! is greater than the fee, equal to the fee, or zero.
//!
//! Both halves of that rationale matter, and they are what keeps the rule from
//! growing:
//!
//! * **Security-sensitive.** NU6.3 closed the Orchard pool to new VALUE, so
//!   anyone still holding Orchard notes has held them since before activation.
//!   Touching Orchard at all is the identifying event: it reveals "this IP
//!   controls legacy Orchard funds" against a finite, shrinking set of holders.
//!   Spending publishes nullifiers whatever the balance nets to.
//! * **Time-insensitive.** Batching costs latency, and Orchard users already
//!   expect legacy-fund movement to be slow. That is what makes the safe default
//!   affordable here.
//!
//! ORCHARD ONLY, NOT IRONWOOD, and that is deliberate. Ironwood is the NEW pool,
//! where ordinary time-sensitive commerce will live, and the time-insensitivity
//! half of the rationale does not hold for it. A transaction with only Ironwood
//! actions must still pass through, so there is no Ironwood arm in this
//! predicate and none should be added.
//!
//! What the widening closed: a transaction must pay a fee, and unless the fee
//! comes from another pool it comes out of Orchard, so most internal shuffling
//! already showed `orchard_value_balance > 0` and the old exit predicate caught
//! it. The gap was the shuffle whose fee is paid from a DIFFERENT pool, which
//! leaves `orchard_value_balance == 0` with Orchard actions still present. That
//! transaction used to be handed to the operator's indexer in the clear.
//!
//! THE SECOND ARM: TRANSPARENT-ONLY SPENDS. A ZIP 320 (TEX) payment from
//! shielded funds is two transactions. The first spends the wallet's notes into
//! a single-use transparent output. The second spends that output to the TEX
//! address and has transparent parts only. When the first touches Orchard it is
//! diverted, and the second names it: its only input is `(txid(first), 0)`.
//! Forwarding the second hands the operator the txid the hub is holding, tied to
//! the wallet's connection, whenever the wallet sends or rebroadcasts it
//! (external report, 2026-10-27).
//!
//! Matching "spends an output of a diverted transaction" would need a record of
//! what was diverted, and the shim keeps none. So the arm diverts every
//! transaction that spends a transparent output and has transparent parts only:
//! no Sprout, Sapling, Orchard or Ironwood data. Every second TEX leg has that
//! shape, and the verdict stays a function of the bytes. The price is latency:
//! every transparent-only send waits for a hub batch, a TEX payment funded from
//! Ironwood included (decided 2026-10-27). A transparent spend that also carries
//! a shielded bundle, such as auto-shielding into Ironwood, still passes through.
//!
//! A post-quantum (PQ) input of a V7 transaction (ZIP 273) is a transparent
//! input: PQ coins belong to the transparent pool, and Bonsai is the signature
//! scheme that spends them, not a pool. A PQ input names its parent's txid as
//! a legacy input does, so a PQ spend with transparent parts only is diverted
//! too (decided 2026-12-13). PQ inputs are large, about 7.9 KB for a
//! single-key Bonsai spend, so the arm diverts only a spend that fits the hub
//! frame ([`is_divertible_transparent`]); a larger one could never be sent to
//! the hub and passes through, as a Sapling transaction too large for its lane
//! does.
//!
//! THE THIRD ARM: SAPLING. A transaction that carries Sapling data (one or more
//! Sapling spends or outputs) is diverted, by presence, in the same form as the
//! Orchard arm, if it fits its hub lane in one flush ([`is_divertible_sapling`]).
//! Sapling is a legacy pool, and a Sapling spend reveals that this IP controls
//! Sapling funds. The hub verifies the Groth16 proofs of a Sapling bundle, so a
//! Sapling transaction gets a proven slot in a batch. The arm keeps the
//! Ironwood boundary of the Orchard arm: an Ironwood-only transaction still
//! passes through.
//!
//! This is the highest-stakes code in the shim. A false negative (a transaction
//! carrying Orchard actions classified as `PassThrough`) is a privacy leak,
//! because the transaction is then broadcast through the operator's own indexer,
//! linking the wallet that holds legacy Orchard funds to the operator's view of
//! the network. A false positive is merely a wasted diversion.
//!
//! Two properties keep this auditable:
//!
//! * **Pure.** No I/O, no state, no clock, no config. The verdict is a total
//!   function of the bytes. Everything here can be exercised by a byte-vector
//!   test.
//! * **Fail-safe for privacy.** Anything that does not parse cleanly is
//!   [`Class::Unparseable`], and the CALLER treats `Unparseable` like
//!   `Migration`, never as a pass-through (with a hub it refuses it with an
//!   error, and neither the hub nor the operator sees the bytes; a
//!   forward-only shim forwards every verdict). The fail-safe policy lives
//!   at the call site, so this module stays
//!   a plain classifier. Use [`Class::treat_as_migration`] so it is written once.
//!
//! Scope note: this module classifies the INNER transaction bytes, that is the
//! `data` field of a decoded `RawTransaction`. gRPC length-prefix framing,
//! `grpc-encoding` compression, and protobuf decoding all happen in the caller.
//! A compressed or malformed gRPC frame never reaches here; the caller must
//! treat those as migrations too, for the same fail-safe reason.

use std::io::Cursor;

use zebra_chain::{serialization::ZcashDeserialize, transaction::Transaction};
use zero_indexer_wire::lane::{self, ShieldedCounts};

/// The verdict for one `SendTransaction` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// The transaction TOUCHES ORCHARD (it carries at least one Orchard action),
    /// TOUCHES SAPLING (Sapling data that fits its hub lane), or it is a
    /// TRANSPARENT-ONLY SPEND. Privacy-critical: must not be broadcast through
    /// the operator's indexer.
    ///
    /// A note on the name. Post-NU6.3 any Orchard activity is legacy-fund
    /// activity, so batching all of it is the right behaviour, but "Migration"
    /// is imprecise for the class as a whole: an Orchard-to-transparent deshield
    /// is not literally a migration into Ironwood, a net-zero internal shuffle
    /// moves nothing anywhere, and a transparent-only spend may have no Orchard
    /// history at all. The variant keeps its name because it is what the log
    /// lines, the routing helper and the operator docs already call the diverted
    /// class; [`is_orchard_touching`], [`is_sapling_touching`] and
    /// [`is_transparent_only_spend`] are the accurate names for the predicates
    /// behind it. All arms log the same label, so an INFO line never says which
    /// kind of transaction was diverted.
    Migration,
    /// A transaction with no Orchard bundle, no Sapling data that fits its hub
    /// lane, and not a transparent-only spend. Ironwood and Sprout transactions
    /// and coinbases land here, with or without transparent parts, which is the
    /// point. Ironwood is the new pool where ordinary time-sensitive commerce
    /// lives, and it is forwarded to the backing indexer.
    PassThrough,
    /// The bytes did not parse as a Zcash transaction. The caller never treats
    /// this as a pass-through (fail-safe for privacy); with a hub it refuses it.
    Unparseable,
}

impl Class {
    /// The routing decision, with the fail-safe folded in exactly once.
    ///
    /// `true` means "do not hand this to the backing indexer" (in production:
    /// divert to the hub). `Unparseable` is `true` on purpose: we would rather
    /// divert a transaction we could not read than leak one we could not read.
    pub fn treat_as_migration(self) -> bool {
        matches!(self, Class::Migration | Class::Unparseable)
    }
}

impl std::fmt::Display for Class {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Class::Migration => "MIGRATION",
            Class::PassThrough => "PASS-THROUGH",
            // The caller logs this as MIGRATION-FAILSAFE; the raw name is kept
            // here so the classifier does not encode routing policy.
            Class::Unparseable => "UNPARSEABLE",
        };
        f.write_str(label)
    }
}

/// Everything the caller needs to log a verdict with its supporting evidence,
/// so an operator can tell genuine Orchard activity from a novel transaction
/// format without re-parsing anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// `"V1".."V7"`, or `"unparseable"`.
    pub version: String,
    /// How many Orchard actions the transaction carries. **The deciding fact
    /// for the Orchard arm**: anything above zero is a `Migration`. An Orchard
    /// bundle is guaranteed non-empty by the wire format
    /// (`orchard::ShieldedData.actions` is an `AtLeastOne`), so this is zero
    /// exactly when there is no Orchard bundle.
    pub orchard_actions: usize,
    /// [`is_divertible_transparent`]. **The deciding fact for the second arm**:
    /// `true` is a `Migration` whatever `orchard_actions` says.
    pub transparent_only: bool,
    /// Orchard value balance in zatoshis. Positive means value LEAVING Orchard.
    ///
    /// **Evidence only, not the predicate.** It was the predicate until Zooko's
    /// widening; now it says how much moved, while `orchard_actions` says
    /// whether to divert. Post-NU6.3 it is always `>= 0`, because a
    /// transaction-level rule forbids value entering the Orchard pool. That is
    /// context for reading the log line, not logic.
    pub orchard_vb: i64,
    /// Ironwood value balance in zatoshis. Negative means value ENTERING Ironwood.
    ///
    /// Not part of the predicate, and it must not become part of it: an
    /// Ironwood-only transaction is ordinary commerce and passes through. It is
    /// logged because it is what tells an operator where an Orchard withdrawal
    /// went (into Ironwood, or out to transparent or Sapling).
    pub ironwood_vb: i64,
    /// Sapling value balance in zatoshis. Evidence only: the Sapling arm reads
    /// the presence of Sapling data, which `sapling_spends` and
    /// `sapling_outputs` show.
    pub sapling_vb: i64,
    /// How many Sapling spends the transaction carries. With
    /// `sapling_outputs`, **the deciding fact for the Sapling arm**: a sum
    /// above zero is a `Migration` when the transaction fits its hub lane.
    pub sapling_spends: usize,
    /// How many Sapling outputs the transaction carries.
    pub sapling_outputs: usize,
    /// `None` when the transaction sets no expiry.
    pub expiry_height: Option<u32>,
    /// Transparent input count, legacy and PQ.
    pub inputs: usize,
    /// Transparent output count, legacy and PQ.
    pub outputs: usize,
    /// Length of the raw transaction bytes classified.
    pub len: usize,
    /// Why the parse failed, for `Class::Unparseable` only.
    pub error: Option<String>,
    /// The verdict itself.
    pub class: Class,
}

impl Evidence {
    /// True when the parse failed because the transaction names a consensus
    /// branch this build does not know.
    ///
    /// This distinguishes the one unparseable case that is not an attack and not
    /// a bug: at a network upgrade, every transaction built for the new branch
    /// fails to parse against a shim compiled before it. `Unparseable` folds into
    /// `treat_as_migration`, which is the right default for garbage — but at an
    /// upgrade boundary it would turn every un-redeployed shim into a
    /// divert-everything box, sending ordinary traffic to the hub (Hornby review,
    /// 2026-08-19).
    ///
    /// The classifier only reports it. What follows is routing policy, in
    /// `intercept::send_transaction`: a shim with a hub refuses the transaction,
    /// and a shim without one forwards it as it forwards everything.
    ///
    /// Matched on the parser's own wording. `zebra-chain` 19 reads a V5, V6 or
    /// V7 header through `zcash_primitives`, which fails with "invalid
    /// consensus branch id" and the id for V5 and V6, and with "unrecognized
    /// consensus branch ID" and the id for V7. The string is pinned by a test below, built from
    /// real bytes, so an upstream rewording fails loudly here rather than
    /// silently turning the signal off.
    pub fn is_unrecognised_branch(&self) -> bool {
        self.error.as_deref().is_some_and(|err| {
            let err = err.to_ascii_lowercase();
            err.contains("invalid consensus branch id")
                || err.contains("unrecognized consensus branch id")
        })
    }

    /// Evidence for bytes that never parsed. Balances and counts are reported as
    /// zero because nothing was read out of them; `error` carries the reason.
    fn unparseable(len: usize, error: String) -> Self {
        Evidence {
            version: "unparseable".to_string(),
            orchard_actions: 0,
            transparent_only: false,
            orchard_vb: 0,
            ironwood_vb: 0,
            sapling_vb: 0,
            sapling_spends: 0,
            sapling_outputs: 0,
            expiry_height: None,
            inputs: 0,
            outputs: 0,
            len,
            error: Some(error),
            class: Class::Unparseable,
        }
    }
}

/// The turnstile predicate.
///
/// ```text
/// divert(tx) := is_orchard_touching(tx)
///             || is_divertible_sapling(tx)
///             || is_divertible_transparent(tx, len)
/// ```
///
/// No version guard, no destination check, no amount, no sign. See the module
/// docs for Zooko's rationale and for the second and third arms.
///
/// Pure: no I/O, no state.
pub fn classify(raw: &[u8]) -> Class {
    classify_with_evidence(raw).class
}

/// The predicate, isolated so it has an accurate name and one place to audit.
///
/// `true` means the transaction carries Orchard actions, which is the
/// privacy-relevant event no matter what its value balance is, which direction
/// that balance points, or where the value landed.
///
/// It is written as "an Orchard bundle is present" rather than "the action count
/// is non-zero" because the two are EXACTLY equivalent and this form cannot be
/// fooled by an empty bundle: `orchard::Bundle` keeps its actions in a
/// `NonEmpty` (src/bundle.rs in the orchard crate), so
/// a bundle that exists has at least one action. `orchard_action_count` reports
/// the count as evidence, and `presence_and_action_count_agree` pins the
/// equivalence.
///
/// `has_orchard_shielded_data()` is version-agnostic
/// (zebra-chain/src/transaction.rs) and returns false for V1..V4, where there is
/// no Orchard bundle at all, so a transparent transaction passes through by the
/// predicate itself rather than by a special case. A V5 Orchard spend leaks the
/// same fact as a V6 one and is caught by the same line.
///
/// The boundary this must NOT cross: Ironwood. A V6 carrying only Ironwood
/// actions reads `has_orchard_shielded_data() == false` and passes through,
/// because Ironwood is the new pool where ordinary time-sensitive commerce lives
/// and Zooko's time-insensitivity rationale does not extend to it. Sapling is
/// the third arm, [`is_sapling_touching`].
pub fn is_orchard_touching(tx: &Transaction) -> bool {
    tx.has_orchard_shielded_data()
}

/// The third arm: the transaction carries Sapling data.
///
/// Written as presence, the same form as [`is_orchard_touching`]. A parsed
/// Sapling bundle has one or more spends or outputs: `sapling-crypto`'s
/// `Bundle::from_parts` returns `None` when both are empty, and V5 and V6 read
/// the bundle through it. `an_empty_sapling_bundle_is_no_bundle` and
/// `presence_and_counts_agree` pin this. The function is version-agnostic, so a
/// V4 Sapling transaction is caught too. The caller refuses V4 as a retired
/// format.
///
/// The arm keeps the Ironwood boundary: an Ironwood-only V6 has no Sapling data
/// and passes through.
pub fn is_sapling_touching(tx: &Transaction) -> bool {
    tx.has_sapling_shielded_data()
}

/// The Sapling arm's verdict. A Sapling transaction too large for its hub
/// lane can never leave the hub queue, so it passes through. Such a large
/// transaction is distinct on chain anyway, so a batch hides little of it.
pub fn is_divertible_sapling(tx: &Transaction) -> bool {
    DivertFacts::of(tx, 0).divertible_sapling()
}

/// The second arm: the transaction spends a transparent output and has
/// transparent parts only.
///
/// This is the shape of the second transaction of a ZIP 320 (TEX) payment from
/// shielded funds, which names the first by its only prevout. See the module
/// docs for why the arm matches the shape rather than the parent.
///
/// A coinbase input is not a spend, so a coinbase transaction reads `false`.
/// `spent_outpoints` reads legacy and PQ inputs alike.
/// Each pool is tested for presence, like [`is_orchard_touching`], rather than
/// through zebra's `has_shielded_data`, which also reads the bundle flags: a
/// bundle with both flags off is still a bundle.
pub fn is_transparent_only_spend(tx: &Transaction) -> bool {
    DivertFacts::of(tx, 0).transparent_only_spend()
}

/// The second arm's verdict: a transparent-only spend whose `len` raw bytes
/// fit the hub frame ([`zero_indexer_wire::MAX_NYM_TX_BYTES`]). A larger one is
/// refused by the shim's hub client before any dial, so diverting it would
/// leave the wallet no way to send it; it passes through instead. The residual
/// leak is an oversized spend of an output of a transaction the hub still
/// holds. A TEX second leg has one input, so it always fits.
pub fn is_divertible_transparent(tx: &Transaction, len: usize) -> bool {
    DivertFacts::of(tx, len).divertible_transparent()
}

/// The facts of a transaction the turnstile predicate reads, and nothing
/// else. [`DivertFacts::divert`] decides on these alone, so the decision is
/// a pure function of booleans and counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct DivertFacts {
    /// An Orchard bundle is present ([`is_orchard_touching`]).
    pub orchard: bool,
    /// Sapling data is present ([`is_sapling_touching`]).
    pub sapling: bool,
    /// An Ironwood bundle is present.
    pub ironwood: bool,
    /// The transaction spends a transparent output, through a legacy or a
    /// post-quantum (PQ) input. A coinbase input is not a spend.
    pub spends_outpoint: bool,
    /// The transaction has transparent inputs, legacy or PQ. The hub's
    /// proven lane refuses both.
    pub transparent_inputs: bool,
    pub joinsplits: usize,
    pub sapling_spends: usize,
    pub sapling_outputs: usize,
    pub orchard_actions: usize,
    pub ironwood_actions: usize,
    /// The raw transaction's length in bytes, for the hub frame.
    pub len: usize,
}

impl DivertFacts {
    /// Read the facts off a parsed transaction of `len` raw bytes.
    pub fn of(tx: &Transaction, len: usize) -> Self {
        Self {
            orchard: tx.has_orchard_shielded_data(),
            sapling: tx.has_sapling_shielded_data(),
            ironwood: tx.has_ironwood_shielded_data(),
            spends_outpoint: tx.spent_outpoints().next().is_some(),
            transparent_inputs: tx.has_transparent_inputs(),
            joinsplits: tx.joinsplit_count(),
            sapling_spends: tx.sapling_spends_count(),
            sapling_outputs: tx.sapling_outputs().count(),
            orchard_actions: tx.orchard_actions().count(),
            ironwood_actions: tx.ironwood_actions().count(),
            len,
        }
    }

    /// The turnstile predicate: the Orchard arm, the Sapling arm, or a
    /// transparent-only spend that fits the hub frame.
    pub fn divert(&self) -> bool {
        self.orchard || self.divertible_sapling() || self.divertible_transparent()
    }

    /// The Sapling arm: Sapling data that fits its hub lane in one flush, by
    /// the lane rules the hub shares ([`zero_indexer_wire::lane`]).
    /// `inputs()` counts legacy inputs only; `transparent_inputs` counts PQ
    /// inputs too, which the hub's proven lane refuses (ZIP 248 commits the
    /// shielded sighashes to the spent PQ coins).
    pub fn divertible_sapling(&self) -> bool {
        let cost = lane::shielded_cost(&ShieldedCounts {
            joinsplits: self.joinsplits,
            sapling_spends: self.sapling_spends,
            sapling_outputs: self.sapling_outputs,
            orchard_actions: self.orchard_actions,
            ironwood_actions: self.ironwood_actions,
        });
        let proven_eligible = lane::proven_eligible(
            self.transparent_inputs,
            self.sapling_spends > 0,
            self.orchard_actions > 0 || self.ironwood_actions > 0,
        );
        self.sapling && lane::fits_a_flush(cost, proven_eligible)
    }

    /// The shape of the second arm: a transparent-only spend.
    pub fn transparent_only_spend(&self) -> bool {
        self.spends_outpoint
            && self.joinsplits == 0
            && !self.sapling
            && !self.orchard
            && !self.ironwood
    }

    /// The second arm's verdict: a transparent-only spend that fits the hub
    /// frame ([`zero_indexer_wire::MAX_NYM_TX_BYTES`]).
    pub fn divertible_transparent(&self) -> bool {
        self.transparent_only_spend() && self.len <= zero_indexer_wire::MAX_NYM_TX_BYTES
    }
}

/// How many Orchard actions the transaction carries. Zero means no Orchard
/// bundle. Reported as evidence in the log line, since it is the deciding fact.
pub fn orchard_action_count(tx: &Transaction) -> usize {
    tx.orchard_actions().count()
}

/// Parse `raw` as one transaction that occupies every byte.
pub(crate) fn parse_exact(raw: &[u8]) -> Result<Transaction, String> {
    let mut cursor = Cursor::new(raw);
    let tx = Transaction::zcash_deserialize(&mut cursor).map_err(|err| err.to_string())?;

    // Zebra's deserializer stops at the end of the transaction and ignores
    // whatever follows, so a body with trailing junk parses Ok. Reject it: we
    // must classify exactly the bytes the backing node would act on, not a
    // prefix of them. Verified: a valid tx plus 16 junk bytes deserializes Ok
    // without this check.
    if cursor.position() != raw.len() as u64 {
        return Err(format!(
            "trailing bytes: parsed {} of {} bytes",
            cursor.position(),
            raw.len()
        ));
    }
    Ok(tx)
}

/// [`classify`], plus the parsed facts the verdict rests on, for logging.
///
/// The verdict this returns is byte-for-byte the same decision `classify`
/// makes: `classify` is defined in terms of this function, so the log line can
/// never disagree with the routing decision.
pub fn classify_with_evidence(raw: &[u8]) -> Evidence {
    let tx = match parse_exact(raw) {
        Ok(tx) => tx,
        Err(error) => return Evidence::unparseable(raw.len(), error),
    };

    // The predicate. Presence of an Orchard bundle or of Sapling data, or a
    // transparent-only spend that fits the hub frame.
    let facts = DivertFacts::of(&tx, raw.len());
    let transparent_only = facts.divertible_transparent();
    let class = if facts.divert() {
        Class::Migration
    } else {
        Class::PassThrough
    };

    // Evidence. None of this gates the verdict.
    //
    // The value-balance accessors each build a ValueBalance with exactly ONE
    // pool slot populated: orchard_value_balance() sets only `orchard`,
    // ironwood_value_balance() sets only `ironwood`. Calling .orchard_amount()
    // on the ironwood balance returns 0, so the selector must match the
    // accessor. That used to be a routing bug waiting to happen; since the
    // widening it can only produce a misleading log line, which is still worth
    // getting right.
    let orchard_actions = orchard_action_count(&tx);
    let orchard_vb = tx.orchard_value_balance().orchard_amount().zatoshis();
    let ironwood_vb = tx.ironwood_value_balance().ironwood_amount().zatoshis();
    let sapling_vb = tx.sapling_value_balance().sapling_amount().zatoshis();
    let sapling_spends = tx.sapling_spends_count();
    let sapling_outputs = tx.sapling_outputs().count();

    // The equivalences the predicate relies on, checked where they are used.
    // A bundle is an AtLeastOne, so an Orchard bundle with zero actions cannot
    // be constructed or deserialized, and a Sapling bundle has one or more
    // spends or outputs. If that ever changes, this fires in debug and CI
    // rather than silently passing a bundle through.
    debug_assert_eq!(
        class == Class::Migration,
        orchard_actions > 0 || is_divertible_sapling(&tx) || transparent_only,
        "an Orchard bundle must carry an action, and a Sapling bundle a spend or an output"
    );

    Evidence {
        version: format!("V{}", tx.version()),
        orchard_actions,
        transparent_only,
        orchard_vb,
        ironwood_vb,
        sapling_vb,
        sapling_spends,
        sapling_outputs,
        expiry_height: tx.expiry_height().map(|height| height.0),
        // `inputs()` and `outputs()` count legacy entries only.
        inputs: tx
            .inputs()
            .len()
            .saturating_add(tx.pq_spent_outpoints().count()),
        outputs: tx.outputs().len().saturating_add(tx.pq_output_count()),
        len: raw.len(),
        error: None,
        class,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// V6 with an Orchard bundle: Orchard(+250_000), Ironwood(-240_000).
    const V6_MIGRATION: &[u8] = include_bytes!("../tests/fixtures/v6_migration.bin");

    /// The same shape with both balances negated: Orchard(-250_000),
    /// Ironwood(+240_000). Under the old exit predicate this was a
    /// `PassThrough`; it carries Orchard actions, so now it is a `Migration`.
    const V6_REVERSE: &[u8] = include_bytes!("../tests/fixtures/v6_reverse.bin");

    /// V6 with an Orchard bundle whose value balance is exactly zero: the
    /// internal shuffle whose fee came from another pool. The gap the widening
    /// closes.
    const V6_ORCHARD_ZERO: &[u8] = include_bytes!("../tests/fixtures/v6_orchard_zero.bin");

    /// V6 with an Ironwood bundle and NO Orchard bundle: ordinary Ironwood
    /// commerce, which must keep passing through.
    const V6_IRONWOOD_ONLY: &[u8] = include_bytes!("../tests/fixtures/v6_ironwood_only.bin");

    /// The Sapling fixtures, built with real proofs by the hub's
    /// `tests/sapling_fixtures.rs`. Each carries Sapling data.
    const SAPLING: [&[u8]; 9] = [
        include_bytes!("../tests/fixtures/v6_sapling_to_ironwood.bin"),
        include_bytes!("../tests/fixtures/v6_ironwood_to_sapling.bin"),
        include_bytes!("../tests/fixtures/v5_sapling_to_sapling.bin"),
        include_bytes!("../tests/fixtures/v6_sapling_to_sapling.bin"),
        include_bytes!("../tests/fixtures/v5_sapling_deshield.bin"),
        include_bytes!("../tests/fixtures/v6_sapling_deshield.bin"),
        include_bytes!("../tests/fixtures/v5_shield_to_sapling.bin"),
        include_bytes!("../tests/fixtures/v6_shield_to_sapling.bin"),
        include_bytes!("../tests/fixtures/v6_sapling_outputs_only.bin"),
    ];

    const V6_TRANSPARENT_ONLY: &[u8] = include_bytes!("../tests/fixtures/v6_transparent_only.bin");

    fn parse(raw: &[u8]) -> Transaction {
        parse_exact(raw).expect("fixture parses")
    }

    #[test]
    fn empty_input_is_unparseable() {
        assert_eq!(classify(&[]), Class::Unparseable);
    }

    #[test]
    fn garbage_is_unparseable() {
        assert_eq!(classify(&[0xff; 64]), Class::Unparseable);
    }

    #[test]
    fn the_predicate_is_the_presence_of_orchard_actions() {
        // Three Orchard bundles with three different value balances: positive,
        // negative, and exactly zero. The predicate does not read any of them.
        for (bytes, name) in [
            (V6_MIGRATION, "orchard_vb > 0"),
            (V6_REVERSE, "orchard_vb < 0"),
            (V6_ORCHARD_ZERO, "orchard_vb == 0"),
        ] {
            let tx = parse(bytes);
            assert!(
                is_orchard_touching(&tx),
                "{name}: Orchard actions are present, so it is diverted"
            );
        }

        // No Orchard bundle: the Ironwood side of the boundary, and the reason
        // the rule stops at Orchard.
        assert!(!is_orchard_touching(&parse(V6_IRONWOOD_ONLY)));
    }

    #[test]
    fn presence_and_action_count_agree() {
        // The equivalence `is_orchard_touching` is written on: an Orchard bundle
        // is an AtLeastOne, so presence and a non-zero count are the same fact.
        for bytes in [V6_MIGRATION, V6_REVERSE, V6_ORCHARD_ZERO, V6_IRONWOOD_ONLY] {
            let tx = parse(bytes);
            assert_eq!(is_orchard_touching(&tx), orchard_action_count(&tx) > 0);
        }
    }

    #[test]
    fn the_sapling_arm_is_the_presence_of_sapling_data() {
        for bytes in SAPLING {
            assert!(is_sapling_touching(&parse(bytes)));
            assert_eq!(classify(bytes), Class::Migration);
        }
        // The Ironwood boundary holds for the Sapling arm too.
        for bytes in [V6_IRONWOOD_ONLY, V6_MIGRATION, V6_TRANSPARENT_ONLY] {
            assert!(!is_sapling_touching(&parse(bytes)));
        }
    }

    #[test]
    fn an_empty_sapling_bundle_is_no_bundle() {
        // A V5 transaction with no transparent parts, `nSpendsSapling = 0`,
        // `nOutputsSapling = 0` and `nActionsOrchard = 0`.
        let mut raw = Vec::new();
        raw.extend_from_slice(&(0x8000_0000u32 | 5).to_le_bytes()); // fOverwintered | version
        raw.extend_from_slice(&0x26A7_270Au32.to_le_bytes()); // nVersionGroupId
        raw.extend_from_slice(&0xC2D6_D0B4u32.to_le_bytes()); // nConsensusBranchId (NU5)
        raw.extend_from_slice(&0u32.to_le_bytes()); // lock_time
        raw.extend_from_slice(&0u32.to_le_bytes()); // expiry_height
        raw.extend_from_slice(&[0; 5]); // tx_in, tx_out, spends, outputs, actions
        let tx = parse(&raw);
        assert!(!tx.has_sapling_shielded_data());
        assert!(!is_sapling_touching(&tx));
        assert_eq!(classify(&raw), Class::PassThrough);
    }

    #[test]
    fn presence_and_counts_agree() {
        for bytes in SAPLING.into_iter().chain([
            V6_MIGRATION,
            V6_REVERSE,
            V6_ORCHARD_ZERO,
            V6_IRONWOOD_ONLY,
            V6_TRANSPARENT_ONLY,
        ]) {
            let evidence = classify_with_evidence(bytes);
            assert_eq!(
                is_sapling_touching(&parse(bytes)),
                evidence.sapling_spends + evidence.sapling_outputs > 0
            );
        }
    }

    #[test]
    fn unparseable_is_routed_like_a_migration() {
        assert!(Class::Migration.treat_as_migration());
        assert!(Class::Unparseable.treat_as_migration());
        assert!(!Class::PassThrough.treat_as_migration());
    }

    #[test]
    fn evidence_and_class_never_disagree() {
        for bytes in [
            &[][..],
            &[0xff; 64][..],
            V6_MIGRATION,
            V6_ORCHARD_ZERO,
            V6_IRONWOOD_ONLY,
        ] {
            assert_eq!(classify(bytes), classify_with_evidence(bytes).class);
        }
    }

    /// One JoinSplit is weight 2. A Sapling cost one under the lane cap fits;
    /// the same cost plus one JoinSplit does not. Intercept refuses a V1 to V4
    /// with Sapling data either way.
    #[test]
    fn one_joinsplit_crosses_the_sapling_lane_cap() {
        fn facts(
            joinsplits: usize,
            spends: usize,
            outputs: usize,
            transparent_inputs: bool,
        ) -> DivertFacts {
            DivertFacts {
                orchard: false,
                sapling: true,
                ironwood: false,
                spends_outpoint: false,
                transparent_inputs,
                joinsplits,
                sapling_spends: spends,
                sapling_outputs: outputs,
                orchard_actions: 0,
                ironwood_actions: 0,
                len: 0,
            }
        }

        // Proven cap 216. 200 spends + 15 outputs = 215; one JoinSplit makes 217.
        assert!(facts(0, 200, 15, false).divertible_sapling());
        assert!(!facts(1, 200, 15, false).divertible_sapling());
        // Unverified cap 64. 63 outputs fit; one JoinSplit makes 65.
        assert!(facts(0, 0, 63, true).divertible_sapling());
        assert!(!facts(1, 0, 63, true).divertible_sapling());
    }
}

#[cfg(test)]
mod branch_id_tests {
    use super::*;

    /// A V5, V6 or V7 transaction header naming `branch`.
    ///
    /// With a branch that does not exist, this is what every V5, V6 and V7
    /// transaction looks like to a shim built before the upgrade that
    /// introduced the branch.
    fn header_with_branch(version: u32, version_group: u32, branch: u32) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(0x8000_0000 | version).to_le_bytes()); // fOverwintered | version
        raw.extend_from_slice(&version_group.to_le_bytes()); // nVersionGroupId
        raw.extend_from_slice(&branch.to_le_bytes()); // nConsensusBranchId
        raw.extend_from_slice(&0u32.to_le_bytes()); // lock_time
        raw.extend_from_slice(&0u32.to_le_bytes()); // expiry_height
        raw.extend_from_slice(&[0u8; 8]);
        raw
    }

    #[test]
    fn an_unknown_consensus_branch_is_reported_as_such() {
        // Pins the parser's wording, which the matcher depends on. Measured,
        // not assumed: with `zebra-chain` 19 the observed string is "io error:
        // invalid consensus branch id 0xdeadbeef" for V5 and V6, and "io
        // error: unrecognized consensus branch ID 0xdeadbeef" for V7. An
        // upstream rewording must fail here rather than silently turning the
        // signal off, because a shim with a hub refuses on it.
        for (version, version_group) in [(5, 0x26A7_270A), (6, 0xD884_B698), (7, 0x8787_A320)] {
            let ev =
                classify_with_evidence(&header_with_branch(version, version_group, 0xDEAD_BEEF));
            assert_eq!(
                ev.class,
                Class::Unparseable,
                "precondition: it does not parse"
            );
            assert!(
                ev.is_unrecognised_branch(),
                "an unknown branch must be distinguishable from garbage, got {:?}",
                ev.error
            );
        }
    }

    #[test]
    fn ordinary_garbage_is_not_reported_as_a_branch_problem() {
        // The signal has to stay quiet for the case it is not about, or an
        // operator learns to ignore it before the upgrade that matters.
        for junk in [&b""[..], &b"not a transaction"[..], &[0xFFu8; 64][..]] {
            let ev = classify_with_evidence(junk);
            assert_eq!(ev.class, Class::Unparseable, "precondition: junk");
            assert!(
                !ev.is_unrecognised_branch(),
                "garbage must not read as a branch problem, got {:?}",
                ev.error
            );
        }
    }
}

/// NU8: V7 transactions (ZIP 248) and their post-quantum (PQ) transparent
/// inputs and outputs (ZIP 273). Written against the ZIP behaviour, so a
/// change in either ZIP or in `zebra-chain`'s reading of it fails here.
#[cfg(test)]
mod nu8_tests {
    use super::*;
    use zebra_chain::{
        amount::Amount,
        block::Height,
        serialization::ZcashSerialize,
        transaction::{Hash, LockTime},
        transparent::{OutPoint, Output, PqFormat, PqInput, PqLock, PqOutput, PqScheme, Script},
    };

    /// About the input script of a single-key Bonsai spend: ZIP 273's worked
    /// example is 7 903 bytes for the whole input.
    const BONSAI_SCRIPT_BYTES: usize = 7_800;

    fn pq_input(index: u32) -> PqInput {
        PqInput {
            outpoint: OutPoint {
                hash: Hash([1; 32]),
                index,
            },
            sequence: u32::MAX,
            unlock_script: Script::new(&[0x51; BONSAI_SCRIPT_BYTES]),
        }
    }

    fn pq_output() -> PqOutput {
        PqOutput::new(
            Amount::try_from(1_000).expect("a valid amount"),
            PqLock {
                format: PqFormat::ZERO,
                scheme: PqScheme::BONSAI,
                commitment: [9; 32],
            },
        )
    }

    fn legacy_output() -> Output {
        Output {
            value: Amount::try_from(1_000).expect("a valid amount"),
            lock_script: Script::new(&[0x51]),
        }
    }

    /// A transparent-only V7 transaction spending `inputs` PQ coins.
    fn pq_spend(inputs: u32, outputs: Vec<Output>, pq_outputs: Vec<PqOutput>) -> Vec<u8> {
        Transaction::test_v7(
            vec![],
            outputs,
            (0..inputs).map(pq_input).collect(),
            pq_outputs,
            LockTime::unlocked(),
            Height(0),
        )
        .zcash_serialize_to_vec()
        .expect("serializing to a Vec cannot fail")
    }

    #[test]
    fn a_pq_spend_is_a_transparent_only_spend() {
        // Decision 1, option A: a PQ input names its parent's txid as a legacy
        // input does, so the second arm counts it.
        let raw = pq_spend(1, vec![legacy_output()], vec![]);
        let tx = parse_exact(&raw).expect("it parses");
        assert!(tx.inputs().is_empty(), "no legacy input");
        assert!(is_transparent_only_spend(&tx));
        let evidence = classify_with_evidence(&raw);
        assert_eq!(evidence.class, Class::Migration);
        assert!(evidence.transparent_only);
        assert_eq!(evidence.version, "V7");
    }

    #[test]
    fn pq_inputs_and_outputs_are_counted() {
        // `inputs()` and `outputs()` count legacy entries only.
        let raw = pq_spend(2, vec![legacy_output()], vec![pq_output()]);
        let evidence = classify_with_evidence(&raw);
        assert_eq!((evidence.inputs, evidence.outputs), (2, 2));
    }

    #[test]
    fn a_pq_output_alone_is_no_spend() {
        // Paying a PQ receiver spends nothing: no arm diverts it by itself.
        let raw = Transaction::test_v7(
            vec![],
            vec![],
            vec![],
            vec![pq_output()],
            LockTime::unlocked(),
            Height(0),
        )
        .zcash_serialize_to_vec()
        .expect("serializing to a Vec cannot fail");
        assert_eq!(classify(&raw), Class::PassThrough);
    }

    #[test]
    fn a_transparent_only_spend_too_large_for_the_hub_frame_passes_through() {
        // Decision 1b-i. Eight Bonsai-sized inputs fit the frame; nine do not,
        // and the hub client would refuse them before any dial.
        let fits = pq_spend(8, vec![legacy_output()], vec![]);
        assert!(fits.len() <= zero_indexer_wire::MAX_NYM_TX_BYTES);
        assert_eq!(classify(&fits), Class::Migration);

        let oversized = pq_spend(9, vec![legacy_output()], vec![]);
        assert!(oversized.len() > zero_indexer_wire::MAX_NYM_TX_BYTES);
        let tx = parse_exact(&oversized).expect("it parses");
        assert!(is_transparent_only_spend(&tx), "the shape still matches");
        assert!(!is_divertible_transparent(&tx, oversized.len()));
        let evidence = classify_with_evidence(&oversized);
        assert_eq!(evidence.class, Class::PassThrough);
        assert!(!evidence.transparent_only);
    }

    #[test]
    fn a_v7_with_an_unregistered_bundle_type_is_unparseable() {
        // ZIP 248 lets a parser read an unknown bundle opaquely. One that did
        // would hide a future pool from the presence-based arms, so this pins
        // `zebra-chain` 19's refusal: such bytes stay fail-safe.
        let mut raw = Vec::new();
        raw.extend_from_slice(&(0x8000_0000u32 | 7).to_le_bytes()); // fOverwintered | version
        raw.extend_from_slice(&0x8787_A320u32.to_le_bytes()); // nVersionGroupId
        raw.extend_from_slice(&0x42E1_3092u32.to_le_bytes()); // nConsensusBranchId (NU8)
        raw.extend_from_slice(&0u32.to_le_bytes()); // nExpiryHeight
        raw.push(0); // nValuePoolDeltas
        raw.extend_from_slice(&[1, 7, 0, 0]); // one effect bundle: type 7, variant 0, empty
        raw.push(0); // nAuthBundles
        let evidence = classify_with_evidence(&raw);
        assert_eq!(evidence.class, Class::Unparseable, "{:?}", evidence.error);
        assert!(!evidence.is_unrecognised_branch());
    }
}

/// Kani proof harness for the turnstile decision. Run with `cargo kani --lib`
/// from `shim`. It covers every input, not a sample.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// For every set of facts, `divert` is the Orchard arm, or Sapling data
    /// whose ZIP 218 cost, summed in `u128` with 2 for each JoinSplit, fits
    /// its lane, or a transparent-only
    /// spend, legacy or post-quantum, that fits the hub frame. The saturated
    /// `u32` cost decides as the wide sum does, for every count up to
    /// `usize::MAX`. An Ironwood-only transaction passes through.
    #[kani::proof]
    fn divert_decides_on_the_wide_cost() {
        let f: DivertFacts = kani::any();
        let wide = |n: usize| n as u128;
        let halo2 = wide(f.orchard_actions) + wide(f.ironwood_actions);
        let cost =
            wide(f.sapling_spends) + wide(f.sapling_outputs) + halo2 + 2 * wide(f.joinsplits);
        let proven = !f.transparent_inputs && (f.sapling_spends > 0 || halo2 > 0);
        let budget = if proven {
            lane::PROVEN_FLUSH_BUDGET
        } else {
            lane::UNVERIFIED_FLUSH_BUDGET
        };
        let sapling = f.sapling && cost <= u128::from(budget);
        let shape =
            f.spends_outpoint && f.joinsplits == 0 && !f.sapling && !f.orchard && !f.ironwood;
        let transparent = shape && wide(f.len) <= wide(zero_indexer_wire::MAX_NYM_TX_BYTES);
        let diverted = f.divert();
        assert_eq!(diverted, f.orchard || sapling || transparent);
        if f.ironwood && !f.orchard && !f.sapling {
            assert!(!diverted, "an Ironwood-only transaction is diverted");
        }
        kani::cover!(diverted && !f.orchard && sapling, "the Sapling arm diverts");
        kani::cover!(diverted && transparent, "the transparent arm diverts");
        kani::cover!(
            shape && !diverted,
            "an oversized transparent-only spend passes through"
        );
        kani::cover!(
            f.sapling && !diverted && cost > u128::from(u32::MAX),
            "a Sapling cost past u32::MAX passes through"
        );
        kani::cover!(
            f.sapling && diverted && proven && cost == u128::from(lane::PROVEN_FLUSH_BUDGET),
            "a full proven lane diverts"
        );
    }
}
