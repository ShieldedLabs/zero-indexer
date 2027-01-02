//! What the hub learns about a submission from its bytes alone, and the one
//! check that makes a junk submission cost its sender something: a Halo2 or
//! Groth16 proof.
//!
//! Admission used to read the bytes for telemetry only (REVIEW #5), so junk was
//! free: 1024 payloads of 64 bytes filled the queue's entry cap for a whole
//! flush window, and forged parseable bytes did the same job. This module sorts
//! every submission into one of three **lanes**, each with its own share of the
//! cap in [`crate::queue`]:
//!
//! * [`Lane::Proven`]: the transaction carries an Orchard bundle or Sapling
//!   data, and no transparent inputs. Every Orchard and Ironwood proof and
//!   signature in it verifies under the post-NU6.3 key, and every Sapling proof
//!   and signature verifies under the Sapling Groth16 keys. A transaction whose
//!   only shielded bundle is Sapling needs one or more Sapling spends. The
//!   signatures bind the proofs to this transaction: a proof alone vouches only
//!   for its own public inputs, which a bundle copied into another transaction
//!   still satisfies. The signatures add no cost to the bundle's owner; the
//!   proof is the cost. A proof or signature that fails is a refusal.
//! * [`Lane::Transparent`]: a transparent-only spend, the shape of a TEX
//!   payment's second leg, which the shim diverts and which carries no proof.
//!   The queue promotes one into the proven lane when its parent is held there.
//!   A post-quantum (PQ) input (ZIP 273) is a transparent input, and the hub
//!   verifies no signature in this lane, Bonsai or ECDSA: a Bonsai signature
//!   commits to the spent coin, which only the chain knows. A V7 transaction
//!   states its fee (ZIP 248), so this lane gets the ZIP 317 fee check for V7.
//! * [`Lane::Unverified`]: every transaction the hub cannot price. A
//!   transaction from a circuit era this build has no key for, Sapling outputs
//!   with no spend and no Halo2 bundle, an Orchard or Sapling transaction with
//!   transparent inputs, legacy or PQ (ZIP 244 and ZIP 248 commit its shielded
//!   sighash to every spent coin, which only the chain knows), and a class an
//!   honest shim never sends.
//!
//! Bytes that are not one whole transaction get no lane: the queue refuses
//! them ([`Inspected::parsed`]).
//!
//! The anchor is the one public input left unchecked: whether the tree root the
//! proof names is a root the chain ever had. That needs chain state and stays the
//! node's job, so a proof against an attacker's own tree verifies here. It still
//! costs a proof, about 2.6 core-seconds for the smallest bundle, which is the
//! point. The same holds for a Groth16 proof of a Sapling spend.
//!
//! **One proof buys one entry.** Signatures are randomized and the attacker can
//! re-sign their own bundle at will, so the payload hash, which keys the queue,
//! would let one proof fill the cap. Each proof therefore also has a
//! [`bundle key`](Inspected::bundle_keys): a hash of its public inputs. An
//! Orchard or Ironwood bundle has one proof, and its key covers the anchor, the
//! flags, and every action's nullifier, `rk`, `cmx` and `cv_net`. Each Sapling
//! spend and output description has its own proof, and so its own key: a
//! spend's anchor, `cv`, nullifier and `rk`, and an output's `cv`, `cmu` and
//! ephemeral key. One key per Sapling bundle would let old descriptions, put in
//! a new group or order, make a new key with no new proof. Changing any input
//! needs a new proof, and an honest rebuild re-randomizes them all. A Groth16
//! proof can be re-randomized without the witness, so a Sapling key excludes
//! the proof bytes. The queue holds at most one entry per bundle key,
//! and refuses a key it has already published to a verdict.

// A panic in a diskless enclave destroys the queue (see `queue.rs`).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::sync::{Arc, LazyLock};

use orchard::bundle::BatchValidator;
use orchard::circuit::{OrchardCircuitVersion, VerifyingKey};
use sapling_crypto::circuit::{
    OutputParameters, OutputVerifyingKey, SpendParameters, SpendVerifyingKey,
};
use sha2::{Digest, Sha256};
use zcash_protocol::value::{BalanceError, ZatBalance};
use zebra_chain::amount::{Amount, NonNegative};
use zebra_chain::parameters::NetworkUpgrade;
use zebra_chain::serialization::ZcashDeserialize;
use zebra_chain::transaction::{zip317, HashType, SigHash, SigHasher, Transaction, UnminedTx};
use zebra_chain::transparent::{OutPoint, Utxo};
use zero_indexer_wire::lane::{self, ShieldedCounts};

/// The verifying key for the NU6.3 Action circuit, which every Orchard and
/// Ironwood bundle from NU6.3 onward commits to (`zebra-consensus`'s
/// `orchard_v6_verifier`). NU8 keeps it, for V5, V6 and V7 bundles alike.
///
/// About 0.8 s to build on four cores and deterministic, so it has no bearing on
/// attestation. `main` forces it before the listeners open, so no submission
/// pays for it.
pub static VERIFYING_KEY: LazyLock<VerifyingKey> =
    LazyLock::new(|| VerifyingKey::build(OrchardCircuitVersion::PostNu6_3));

/// The verifying keys of the Sapling Spend and Output circuits, unchanged since
/// Sapling activation.
///
/// Each key is the first part of the official parameters file, embedded as
/// bytes; a test pins them to the official parameters. `groth16` reads a key and
/// then five length-prefixed point vectors, so the key and 20 zero bytes read as
/// parameters with empty vectors. The points are checked on read. `main` forces
/// this before the listeners open, and exits on `Err`.
pub static SAPLING_VERIFYING_KEYS: LazyLock<io::Result<(SpendVerifyingKey, OutputVerifyingKey)>> =
    LazyLock::new(|| {
        let empty = [0u8; 20];
        let spend =
            SpendParameters::read(include_bytes!("sapling-spend.vk").chain(&empty[..]), true)?;
        let output =
            OutputParameters::read(include_bytes!("sapling-output.vk").chain(&empty[..]), true)?;
        Ok((spend.verifying_key(), output.verifying_key()))
    });

/// Which share of the queue's entry cap a submission draws on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Proven,
    Transparent,
    Unverified,
}

type OrchardBundle = orchard::bundle::Bundle<orchard::bundle::Authorized, ZatBalance>;
type SaplingBundle = sapling_crypto::Bundle<sapling_crypto::bundle::Authorized, ZatBalance>;

/// The signature messages of one bundle: one per Orchard or Ironwood action,
/// or per Sapling spend, in order, and one for the binding signature. Before
/// V7 every one is the transaction's shared sighash; a V7 transaction
/// (ZIP 248) gives each its own.
struct Messages {
    each: Vec<[u8; 32]>,
    binding: [u8; 32],
}

/// The bundles of a [`Lane::Proven`] candidate, with their signature
/// messages, held until [`Inspected::verify`].
struct Pending {
    orchard: Option<(OrchardBundle, Messages)>,
    ironwood: Option<(OrchardBundle, Messages)>,
    sapling: Option<(SaplingBundle, Messages)>,
}

/// One submission, read.
pub struct Inspected {
    /// Computed from the bytes. `None` when they do not parse.
    pub txid: Option<String>,
    /// `None` means no expiry (ZIP 203 `nExpiryHeight == 0`) or no parse.
    pub expiry: Option<u32>,
    pub lane: Lane,
    /// One per Orchard and Ironwood bundle, then one per Sapling spend and
    /// output description, in that order, for a candidate whose proofs the hub
    /// can read.
    pub bundle_keys: Vec<[u8; 32]>,
    /// The Orchard bundle's nullifiers, for a [`Lane::Proven`] candidate only:
    /// what [`crate::spent`] checks against the chain. Empty when the
    /// transaction has no Orchard bundle.
    pub orchard_nullifiers: Vec<[u8; 32]>,
    /// The Ironwood bundle's nullifiers, for a [`Lane::Proven`] candidate
    /// only. The queue indexes them. Empty when the transaction has no
    /// Ironwood bundle.
    pub ironwood_nullifiers: Vec<[u8; 32]>,
    /// The Sapling bundle's spend nullifiers, for a [`Lane::Proven`] candidate
    /// only. Empty when the transaction has no Sapling spend.
    pub sapling_nullifiers: Vec<[u8; 32]>,
    /// The outpoints a [`Lane::Transparent`] spend consumes, legacy inputs
    /// first, then PQ inputs.
    pub spends: Vec<OutPoint>,
    /// How many transparent outputs the transaction has, legacy and PQ: how
    /// many second legs it could fund. ZIP 248 numbers PQ output `j` as
    /// `tx_out_count + j`, so every index below this is an output.
    pub transparent_outputs: usize,
    /// The ZIP 218 shielded cost: Sapling spends and outputs, Orchard and
    /// Ironwood actions, and two per JoinSplit. 0 when the bytes do not parse.
    pub shielded_cost: u32,
    /// `true` when a [`Lane::Proven`] candidate, or a V7 [`Lane::Transparent`]
    /// spend, fails `zebra-chain`'s ZIP 317 mempool fee checks. Checked before
    /// proof verification. A transparent spend before V7 is never underpaid
    /// here: its fee needs the prevouts.
    pub underpaid: bool,
    /// `true` when a V7 transaction, in any lane, breaks a transaction-local
    /// consensus rule of ZIP 248 or ZIP 219: [`breaks_v7_rules`]. Never set
    /// before V7.
    pub breaks_v7_rules: bool,
    /// `true` when the transaction, of any version, breaks ZIP 219 once NU8
    /// is active: [`pays_into_sapling`]. Whether NU8 is active at the height
    /// it would be mined is the queue's call.
    pub pays_into_sapling: bool,
    /// The upgrade that the consensus branch id names. `None` for V4 and
    /// older, which carry no branch id, for an id this build does not know,
    /// and when the bytes do not parse. Whether it is the branch of the block
    /// that would mine it is the queue's call.
    pub branch: Option<NetworkUpgrade>,
    pending: Option<Pending>,
}

/// A candidate with no transaction behind it, for the queue's state-machine
/// test (`queue::state_machine`). [`Inspected::needs_proof`] is
/// `pending.is_some()`, so a `Pending` with no bundle in it sets it, and no
/// Orchard or Sapling bundle is built. The other fields are public: the test
/// sets them on the value returned. It never calls [`Inspected::verify`].
#[cfg(test)]
impl Inspected {
    pub(crate) fn for_test(lane: Lane, needs_proof: bool) -> Self {
        Self {
            txid: None,
            expiry: None,
            lane,
            bundle_keys: Vec::new(),
            orchard_nullifiers: Vec::new(),
            ironwood_nullifiers: Vec::new(),
            sapling_nullifiers: Vec::new(),
            spends: Vec::new(),
            transparent_outputs: 0,
            shielded_cost: 0,
            underpaid: false,
            breaks_v7_rules: false,
            pays_into_sapling: false,
            branch: None,
            pending: needs_proof.then_some(Pending {
                orchard: None,
                ironwood: None,
                sapling: None,
            }),
        }
    }
}

impl Inspected {
    /// Whether the bytes are one whole transaction: they deserialize, and no
    /// byte follows. The queue refuses a submission that is not.
    pub fn parsed(&self) -> bool {
        self.txid.is_some()
    }

    /// Whether [`Self::verify`] has work to do.
    pub fn needs_proof(&self) -> bool {
        self.pending.is_some()
    }

    /// Verify every signature and every proof. About 9 ms for a two-bundle
    /// migration on four cores, 30 ms on one. `true` when there is nothing to
    /// verify.
    pub fn verify(&self) -> bool {
        let Some(pending) = &self.pending else {
            return true;
        };
        // Reject repeated proof keys or repeated nullifiers within one
        // transaction before any signature or proof work: one proof buys one
        // unit of shielded cost, and duplicate nullifiers are consensus-invalid.
        if has_duplicates(&self.bundle_keys)
            || has_duplicates(&self.orchard_nullifiers)
            || has_duplicates(&self.ironwood_nullifiers)
            || has_duplicates(&self.sapling_nullifiers)
        {
            return false;
        }
        // Signatures first and proofs second, inside one validator: a bad
        // signature costs 0.4 ms, and both bundles share the proof batch's
        // final multi-exponentiation. An empty batch is valid.
        let mut batch = BatchValidator::new(&VERIFYING_KEY);
        for (bundle, messages) in pending.orchard.iter().chain(&pending.ironwood) {
            if batch
                .add_bundle_with_sighashes(bundle, &messages.each, messages.binding)
                .is_err()
            {
                return false;
            }
        }
        if !batch.validate(rand010::rng()) {
            return false;
        }
        let Some((sapling, messages)) = &pending.sapling else {
            return true;
        };
        // A key that failed to load verifies nothing.
        let Ok((spend_vk, output_vk)) = &*SAPLING_VERIFYING_KEYS else {
            return false;
        };
        // A present bundle has one or more descriptions, so this always queues
        // its binding signature and the Groth16 batch has work.
        let mut batch = sapling_crypto::BatchValidator::new();
        batch.check_bundle_with_sighashes(sapling.clone(), &messages.each, messages.binding)
            && batch.validate(spend_vk, output_vk, rand010::rng())
    }
}

/// Read a submission. Cheap, about 0.1 ms: the proof check is [`Inspected::verify`],
/// which the queue runs only after its cheaper refusals.
///
/// `nExpiryHeight == 0` means the transaction has no expiry (ZIP 203), so it is
/// folded to `None` here: infinitely far away.
pub fn inspect(tx_bytes: &[u8]) -> Inspected {
    let mut inspected = Inspected {
        txid: None,
        expiry: None,
        lane: Lane::Unverified,
        bundle_keys: Vec::new(),
        orchard_nullifiers: Vec::new(),
        ironwood_nullifiers: Vec::new(),
        sapling_nullifiers: Vec::new(),
        spends: Vec::new(),
        transparent_outputs: 0,
        shielded_cost: 0,
        underpaid: false,
        breaks_v7_rules: false,
        pays_into_sapling: false,
        branch: None,
        pending: None,
    };

    let mut cursor = Cursor::new(tx_bytes);
    let Ok(tx) = Transaction::zcash_deserialize(&mut cursor) else {
        return inspected;
    };
    // Trailing bytes after a transaction: the node acts on bytes the hub's
    // parse never read, so nothing here can vouch for them. The shim calls the
    // same bytes unparseable, and so does this: no txid, no expiry.
    if usize::try_from(cursor.position()).ok() != Some(tx_bytes.len()) {
        return inspected;
    }

    inspected.txid = Some(tx.hash().to_string());
    inspected.expiry = tx
        .expiry_height()
        .map(|height| height.0)
        .filter(|height| *height != 0);
    // `outputs()` counts legacy outputs only.
    inspected.transparent_outputs = tx.outputs().len().saturating_add(tx.pq_output_count());
    inspected.shielded_cost = shielded_cost(&tx);
    inspected.breaks_v7_rules = breaks_v7_rules(&tx, tx_bytes);
    inspected.pays_into_sapling = pays_into_sapling(&tx);
    inspected.branch = tx.network_upgrade();

    if tx.has_orchard_shielded_data() || tx.has_sapling_shielded_data() {
        if let Some(pending) = prove_candidate(&tx) {
            inspected.bundle_keys = pending
                .orchard
                .iter()
                .chain(&pending.ironwood)
                .map(|(bundle, _)| bundle_key(bundle))
                .chain(
                    pending
                        .sapling
                        .iter()
                        .flat_map(|(bundle, _)| sapling_description_keys(bundle)),
                )
                .collect();
            inspected.orchard_nullifiers = pending
                .orchard
                .iter()
                .flat_map(|(bundle, _)| bundle.actions().iter())
                .map(|action| action.nullifier().to_bytes())
                .collect();
            inspected.ironwood_nullifiers = pending
                .ironwood
                .iter()
                .flat_map(|(bundle, _)| bundle.actions().iter())
                .map(|action| action.nullifier().to_bytes())
                .collect();
            inspected.sapling_nullifiers = pending
                .sapling
                .iter()
                .flat_map(|(bundle, _)| bundle.shielded_spends())
                .map(|spend| spend.nullifier().0)
                .collect();
            inspected.lane = Lane::Proven;
            inspected.underpaid = !passes_zip317(tx, tx_bytes.len());
            inspected.pending = Some(pending);
        }
    } else if is_transparent_only_spend(&tx) {
        inspected.lane = Lane::Transparent;
        inspected.spends = tx.spent_outpoints().collect();
        inspected.underpaid = transparent_underpaid(tx, tx_bytes);
    }
    inspected
}

/// The bundles and sighash of an Orchard- or Sapling-touching transaction, or
/// `None` when this build cannot verify it or the lane rule refuses it.
///
/// The circuit era comes from the transaction's own consensus branch id. An era
/// this build has no key for goes to the unverified lane. Over the mixnet a
/// refusal is silent, so a hub that lags an upgrade must degrade to the old
/// free admission and keep queueing every migration.
///
/// The match mirrors `zebra-consensus`'s `orchard_v5_verifier_for` and is
/// exhaustive for the same reason: a new upgrade fails this build until it is
/// bound to a key.
fn prove_candidate(tx: &Transaction) -> Option<Pending> {
    use NetworkUpgrade::*;

    let nu = tx.network_upgrade()?;
    match nu {
        // Before NU6.3: other circuits, which this build has no key for.
        Genesis | BeforeOverwinter | Overwinter | Sapling | Blossom | Heartwood | Canopy | Nu5
        | Nu6 | Nu6_1 | Nu6_2 => return None,
        // The NU6.3 circuit, which `VERIFYING_KEY` is built for. NU8 keeps it
        // (`zebra-consensus` 23 binds `Nu6_3 | Nu7 | Nu8` to one verifier).
        Nu6_3 | Nu7 | Nu8 => {}
        #[cfg(zcash_unstable = "zfuture")]
        ZFuture => {}
    }
    // A transparent input commits the shielded sighash to the coin it spends,
    // which only the chain knows: a legacy prevout under ZIP 244, and a PQ coin
    // under ZIP 248 (S.4b). Without the sighash nothing binds the proofs to
    // this transaction, so such a transaction gets no proven slot.
    // `has_transparent_inputs` counts PQ inputs; `inputs()` does not.
    if tx.has_transparent_inputs() {
        return None;
    }
    let sighasher = tx
        .sighasher(nu, Arc::new(Vec::new()), Arc::new(Vec::new()))
        .ok()?;
    let pending = if tx.version() >= 7 {
        v7_pending(&sighasher)?
    } else {
        shared_pending(&sighasher)
    };
    // An output-only Sapling proof needs no note, so it is the cheapest proof
    // to make: it buys a proven slot only next to a Halo2 bundle.
    let halo2 = pending.orchard.is_some() || pending.ironwood.is_some();
    let sapling_spends = pending
        .sapling
        .as_ref()
        .is_some_and(|(bundle, _)| !bundle.shielded_spends().is_empty());
    lane::proven_eligible(tx.has_transparent_inputs(), sapling_spends, halo2).then_some(pending)
}

/// The bundles of a V5 or V6 transaction, whose signatures all sign the one
/// shared sighash.
fn shared_pending(sighasher: &SigHasher) -> Pending {
    let sighash = sighasher.sighash(HashType::ALL, None).0;
    let messages = |n: usize| Messages {
        each: vec![sighash; n],
        binding: sighash,
    };
    Pending {
        orchard: sighasher.orchard_bundle().map(|bundle| {
            let n = bundle.actions().len();
            (bundle, messages(n))
        }),
        ironwood: sighasher.ironwood_bundle().map(|bundle| {
            let n = bundle.actions().len();
            (bundle, messages(n))
        }),
        sapling: sighasher.sapling_bundle().map(|bundle| {
            let n = bundle.shielded_spends().len();
            (bundle, messages(n))
        }),
    }
}

/// The bundles of a V7 transaction (ZIP 248), each signature with its own
/// sighash. A V7 transaction has no shared sighash, and `zebra-chain` panics
/// when asked for one, so this never asks. `None` when a bundle comes without
/// its sighashes, which `zebra-chain` 19 never does for V7: the transaction
/// then gets no proven slot rather than a bundle with unchecked signatures.
fn v7_pending(sighasher: &SigHasher) -> Option<Pending> {
    fn pair<B>(
        bundle: Option<B>,
        sighashes: Option<(Vec<SigHash>, SigHash)>,
    ) -> Option<Option<(B, Messages)>> {
        match (bundle, sighashes) {
            (None, _) => Some(None),
            (Some(_), None) => None,
            (Some(bundle), Some((each, binding))) => Some(Some((
                bundle,
                Messages {
                    each: each.into_iter().map(|sighash| sighash.0).collect(),
                    binding: binding.0,
                },
            ))),
        }
    }
    Some(Pending {
        orchard: pair(sighasher.orchard_bundle(), sighasher.v7_orchard_sighashes())?,
        ironwood: pair(
            sighasher.ironwood_bundle(),
            sighasher.v7_ironwood_sighashes(),
        )?,
        sapling: pair(sighasher.sapling_bundle(), sighasher.v7_sapling_sighashes())?,
    })
}

/// Whether a [`Lane::Proven`] candidate (which has no transparent inputs,
/// legacy or PQ) passes `zebra-chain`'s ZIP 317 mempool fee checks. From NU8
/// these are Revision 3.
fn passes_zip317(tx: Transaction, tx_bytes_len: usize) -> bool {
    // `value_balance` panics on an input whose coin the map lacks; the caller
    // has checked that there is none.
    let Ok(vb) = tx.value_balance(&HashMap::<OutPoint, Utxo>::new()) else {
        return false;
    };
    let Ok(miner_fee) = vb.remaining_transaction_value() else {
        return false;
    };
    fee_passes_zip317(tx, miner_fee, tx_bytes_len)
}

/// `zebra-chain`'s ZIP 317 mempool checks for `tx` paying `miner_fee`.
fn fee_passes_zip317(tx: Transaction, miner_fee: Amount<NonNegative>, tx_bytes_len: usize) -> bool {
    let unmined = UnminedTx::from(Arc::new(tx));
    let unpaid = zip317::unpaid_actions(&unmined, miner_fee);
    zip317::mempool_checks(unpaid, miner_fee, tx_bytes_len).is_ok()
}

/// Whether a [`Lane::Transparent`] spend fails ZIP 317 on the fee it states.
///
/// Only a V7 transaction states its fee (ZIP 248's fee bundle); an earlier
/// one's fee needs its prevouts, so it is never underpaid here. The stated fee
/// is unchecked until the transaction is mined, so this refuses an honest
/// underpayment, which the node would refuse anyway, and an attacker can still
/// state any fee. A Bonsai input costs 10 logical actions under Revision 3.
fn transparent_underpaid(tx: Transaction, tx_bytes: &[u8]) -> bool {
    use zcash_primitives::transaction::Transaction as RawTx;
    use zcash_protocol::consensus::BranchId;

    if tx.version() < 7 {
        return false;
    }
    // The branch id argument only matters for V4 and older; a V7 header names
    // its own. This parse already succeeded once, through `zebra-chain`.
    let Ok(raw) = RawTx::read(tx_bytes, BranchId::Nu8) else {
        return true;
    };
    let fee = match raw.fee_paid(|_| Ok::<_, BalanceError>(None)) {
        Ok(Some(fee)) => fee,
        // A V7 coinbase states no fee, and is not a spend; a positive fee
        // delta is invalid.
        Ok(None) | Err(_) => return true,
    };
    let Ok(miner_fee) = Amount::<NonNegative>::try_from(u64::from(fee)) else {
        return true;
    };
    !fee_passes_zip317(tx, miner_fee, tx_bytes.len())
}

/// Whether a V7 transaction breaks a transaction-local consensus rule, by
/// `zcash_primitives`'s `check_v7_consensus_rules`: ZIP 248's rules, and
/// ZIP 219's from NU8 (no value into the Sapling pool, and no Sapling output
/// in a coinbase). It checks no proof, no signature and no chain state, and
/// infers no activation height. Before V7 nothing here applies.
///
/// A transaction `zcash_primitives` cannot read, or one with a bundle type it
/// does not know (`UnsupportedBundles`), is not refused here: a hub that lags
/// an upgrade keeps queueing what it cannot judge, and the node decides.
fn breaks_v7_rules(tx: &Transaction, tx_bytes: &[u8]) -> bool {
    use zcash_primitives::transaction::{Transaction as RawTx, V7ConsensusError};
    use zcash_protocol::consensus::BranchId;

    if tx.version() < 7 {
        return false;
    }
    // As in `transparent_underpaid`: a V7 header names its own branch.
    let Ok(raw) = RawTx::read(tx_bytes, BranchId::Nu8) else {
        return false;
    };
    match raw.check_v7_consensus_rules() {
        Ok(()) | Err(V7ConsensusError::UnsupportedBundles) => false,
        Err(_) => true,
    }
}

/// Whether `tx` breaks ZIP 219 once NU8 is active, in any transaction
/// version: value enters the Sapling pool (a negative Sapling value balance),
/// or a coinbase carries a Sapling output, a zero-valued one included. Before
/// NU8 both are valid, so this alone refuses nothing.
fn pays_into_sapling(tx: &Transaction) -> bool {
    i64::from(tx.sapling_value_balance().sapling_amount()) < 0
        || (tx.is_coinbase() && tx.sapling_outputs().next().is_some())
}

/// The hash of one bundle's proof inputs. Equal keys mean the same proof; a
/// different key costs a new one.
fn bundle_key(bundle: &OrchardBundle) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"zero-indexer-hub bundle key v1");
    hasher.update(bundle.anchor().to_bytes());
    let flags = bundle.flags();
    hasher.update([u8::from(flags.spends_enabled())
        | u8::from(flags.outputs_enabled()) << 1
        | u8::from(flags.cross_address_enabled()) << 2]);
    for action in bundle.actions() {
        hasher.update(action.nullifier().to_bytes());
        hasher.update(<[u8; 32]>::from(action.rk()));
        hasher.update(action.cmx().to_bytes());
        hasher.update(action.cv_net().to_bytes());
    }
    hasher.finalize().into()
}

/// One key per Sapling description: the hash of the public inputs of its
/// Groth16 proof, the Sapling twin of [`bundle_key`]. Excludes the proofs and
/// all signatures: a Groth16 proof re-randomizes without the witness.
fn sapling_description_keys(bundle: &SaplingBundle) -> Vec<[u8; 32]> {
    let spends = bundle.shielded_spends().iter().map(|spend| {
        let mut hasher = Sha256::new();
        hasher.update(b"zero-indexer-hub sapling spend key v1");
        hasher.update(spend.anchor().to_bytes());
        hasher.update(spend.cv().to_bytes());
        hasher.update(spend.nullifier().0);
        hasher.update(<[u8; 32]>::from(*spend.rk()));
        <[u8; 32]>::from(hasher.finalize())
    });
    let outputs = bundle.shielded_outputs().iter().map(|output| {
        let mut hasher = Sha256::new();
        hasher.update(b"zero-indexer-hub sapling output key v1");
        hasher.update(output.cv().to_bytes());
        hasher.update(output.cmu().to_bytes());
        hasher.update(output.ephemeral_key().0);
        <[u8; 32]>::from(hasher.finalize())
    });
    spends.chain(outputs).collect()
}

fn has_duplicates(items: &[[u8; 32]]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    items.iter().any(|item| !seen.insert(item))
}

/// The ZIP 218 shielded cost of `tx`, by the shared formula
/// ([`lane::shielded_cost`]).
fn shielded_cost(tx: &Transaction) -> u32 {
    lane::shielded_cost(&ShieldedCounts {
        joinsplits: tx.joinsplit_count(),
        sapling_spends: tx.sapling_spends_count(),
        sapling_outputs: tx.sapling_outputs().count(),
        orchard_actions: tx.orchard_actions().count(),
        ironwood_actions: tx.ironwood_actions().count(),
    })
}

/// The shape of the shim's second arm: the transaction spends a transparent
/// output, legacy or PQ (`spent_outpoints` reads both), and has transparent
/// parts only. The shim also lets one that does not fit its hub frame pass
/// through; the queue refuses such bytes as too large.
fn is_transparent_only_spend(tx: &Transaction) -> bool {
    tx.spent_outpoints().next().is_some()
        && tx.joinsplit_count() == 0
        && !tx.has_sapling_shielded_data()
        && !tx.has_orchard_shielded_data()
        && !tx.has_ironwood_shielded_data()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;

    const PROVEN_A: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
    const PROVEN_A_RESIGNED: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a_resigned.bin");
    const PROVEN_A_BAD_SIG: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a_bad_sig.bin");
    const PROVEN_B: &[u8] = include_bytes!("../tests/fixtures/v6_proven_b.bin");
    // A V7 migration (ZIP 248) with a P2PKH and a PQ output, and the same
    // bundles signed over one shared sighash.
    const V7_PROVEN_A: &[u8] = include_bytes!("../tests/fixtures/v7_proven_a.bin");
    const V7_PROVEN_A_SHARED_SIG: &[u8] =
        include_bytes!("../tests/fixtures/v7_proven_a_shared_sig.bin");
    // A V7 Sapling spend into Ironwood (tests/sapling_fixtures.rs), and the
    // same bundles with every Sapling signature over the Sapling binding
    // sighash alone. Its Ironwood signatures are good.
    const V7_SAPLING_TO_IRONWOOD: &[u8] =
        include_bytes!("../tests/fixtures/v7_sapling_to_ironwood.bin");
    const V7_SAPLING_TO_IRONWOOD_SHARED_SIG: &[u8] =
        include_bytes!("../tests/fixtures/v7_sapling_to_ironwood_shared_sig.bin");
    // The shim's fixtures parse, and their proofs are zero-filled.
    const ZERO_PROOF: &[u8] = include_bytes!("../../shim/tests/fixtures/v6_migration.bin");
    const IRONWOOD_ONLY: &[u8] = include_bytes!("../../shim/tests/fixtures/v6_ironwood_only.bin");
    const TRANSPARENT_ONLY: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_transparent_only.bin");
    // The Sapling fixtures carry real Groth16 proofs (tests/sapling_fixtures.rs).
    pub(crate) const SAPLING_TO_IRONWOOD: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_sapling_to_ironwood.bin");
    pub(crate) const SAPLING_TO_IRONWOOD_RESIGNED: &[u8] =
        include_bytes!("../tests/fixtures/v6_sapling_to_ironwood_resigned.bin");
    const SAPLING_TO_IRONWOOD_BAD_SIG: &[u8] =
        include_bytes!("../tests/fixtures/v6_sapling_to_ironwood_bad_sig.bin");
    const SAPLING_TO_IRONWOOD_BAD_PROOF: &[u8] =
        include_bytes!("../tests/fixtures/v6_sapling_to_ironwood_bad_proof.bin");
    const IRONWOOD_TO_SAPLING: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_ironwood_to_sapling.bin");
    const V5_SAPLING_TO_SAPLING: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v5_sapling_to_sapling.bin");
    pub(crate) const SAPLING_TO_SAPLING: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_sapling_to_sapling.bin");
    const V5_SAPLING_DESHIELD: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v5_sapling_deshield.bin");
    const SAPLING_DESHIELD: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_sapling_deshield.bin");
    const V5_SHIELD_TO_SAPLING: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v5_shield_to_sapling.bin");
    const SHIELD_TO_SAPLING: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_shield_to_sapling.bin");
    const SAPLING_OUTPUTS_ONLY: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_sapling_outputs_only.bin");
    // A real migration from mainnet block 3,555,662, after NU7.
    const MAINNET_NU7_MIGRATION: &[u8] =
        include_bytes!("../../shim/tests/fixtures/mainnet_nu7_migration.bin");

    #[test]
    fn a_proven_migration_verifies_in_the_proven_lane() {
        let inspected = inspect(PROVEN_A);
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(
            inspected.bundle_keys.len(),
            2,
            "an Orchard and an Ironwood bundle"
        );
        assert_eq!(inspected.transparent_outputs, 1);
        assert!(inspected.txid.is_some());
        assert!(inspected.verify());
    }

    #[test]
    fn the_sapling_verifying_keys_are_the_official_ones() {
        let (spend, output) = wagyu_zcash_parameters::load_sapling_parameters();
        let spend_vk: &[u8] = include_bytes!("sapling-spend.vk");
        let output_vk: &[u8] = include_bytes!("sapling-output.vk");
        assert_eq!(spend_vk, &spend[..spend_vk.len()]);
        assert_eq!(output_vk, &output[..output_vk.len()]);
        assert!(
            SAPLING_VERIFYING_KEYS.is_ok(),
            "the keys load with point checks on"
        );
    }

    #[test]
    fn a_proven_sapling_to_ironwood_verifies_in_the_proven_lane() {
        let inspected = inspect(SAPLING_TO_IRONWOOD);
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(
            inspected.bundle_keys.len(),
            4,
            "an Ironwood bundle, and one key per Sapling description"
        );
        assert!(inspected.verify());
    }

    #[test]
    fn a_proven_ironwood_to_sapling_verifies() {
        let inspected = inspect(IRONWOOD_TO_SAPLING);
        assert_eq!(inspected.lane, Lane::Proven);
        // An Ironwood bundle, and one key per Sapling description.
        assert_eq!(inspected.bundle_keys.len(), 3);
        assert!(inspected.verify());
    }

    #[test]
    fn a_proven_sapling_to_sapling_verifies() {
        for bytes in [V5_SAPLING_TO_SAPLING, SAPLING_TO_SAPLING] {
            let inspected = inspect(bytes);
            assert_eq!(inspected.lane, Lane::Proven);
            // One key per Sapling description.
            assert_eq!(inspected.bundle_keys.len(), 3);
            assert!(inspected.verify());
        }
    }

    #[test]
    fn a_sapling_deshield_verifies() {
        for bytes in [V5_SAPLING_DESHIELD, SAPLING_DESHIELD] {
            let inspected = inspect(bytes);
            assert_eq!(inspected.lane, Lane::Proven);
            assert_eq!(inspected.transparent_outputs, 1);
            assert!(inspected.verify());
        }
    }

    #[test]
    fn sapling_to_ironwood_has_no_orchard_nullifiers() {
        assert!(inspect(SAPLING_TO_IRONWOOD).orchard_nullifiers.is_empty());
    }

    #[test]
    fn the_sapling_nullifiers_are_read_from_the_sapling_bundle() {
        let tx = Transaction::zcash_deserialize(SAPLING_TO_IRONWOOD).unwrap();
        let expected: Vec<[u8; 32]> = tx.sapling_nullifiers().map(|nf| nf.into()).collect();
        assert_eq!(expected.len(), 1);
        assert_eq!(inspect(SAPLING_TO_IRONWOOD).sapling_nullifiers, expected);
        assert!(inspect(PROVEN_A).sapling_nullifiers.is_empty());
    }

    #[test]
    fn the_ironwood_nullifiers_are_read_from_the_ironwood_bundle() {
        // Each action carries a nullifier, also an action with a dummy spend.
        for bytes in [IRONWOOD_TO_SAPLING, SAPLING_TO_IRONWOOD, PROVEN_A] {
            let tx = Transaction::zcash_deserialize(bytes).unwrap();
            let expected: Vec<[u8; 32]> = tx.ironwood_nullifiers().map(|nf| nf.into()).collect();
            assert_eq!(expected.len(), 2);
            let inspected = inspect(bytes);
            assert_eq!(inspected.ironwood_nullifiers, expected);
            assert!(expected
                .iter()
                .all(|nf| !inspected.orchard_nullifiers.contains(nf)));
        }
        assert!(inspect(SAPLING_TO_SAPLING).ironwood_nullifiers.is_empty());
    }

    #[test]
    fn a_bad_sapling_proof_fails() {
        // The signatures are the good fixture's own; only the spend proof is
        // another bundle's.
        let inspected = inspect(SAPLING_TO_IRONWOOD_BAD_PROOF);
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(
            inspected.bundle_keys,
            inspect(SAPLING_TO_IRONWOOD).bundle_keys
        );
        assert!(!inspected.verify());
    }

    #[test]
    fn a_sapling_signature_over_the_wrong_sighash_fails() {
        let inspected = inspect(SAPLING_TO_IRONWOOD_BAD_SIG);
        assert_eq!(
            inspected.bundle_keys,
            inspect(SAPLING_TO_IRONWOOD).bundle_keys
        );
        assert!(!inspected.verify());
    }

    #[test]
    fn re_signing_a_sapling_bundle_keeps_its_key() {
        assert_ne!(SAPLING_TO_IRONWOOD, SAPLING_TO_IRONWOOD_RESIGNED);
        let resigned = inspect(SAPLING_TO_IRONWOOD_RESIGNED);
        assert!(resigned.verify());
        assert_eq!(
            resigned.bundle_keys,
            inspect(SAPLING_TO_IRONWOOD).bundle_keys
        );
    }

    #[test]
    fn a_transparent_input_keeps_a_valid_sapling_bundle_out_of_the_proven_lane() {
        for bytes in [SAPLING_TO_IRONWOOD, V5_SAPLING_TO_SAPLING] {
            let inspected = inspect(&with_transparent_input(bytes));
            assert_eq!(inspected.lane, Lane::Unverified);
            assert!(inspected.bundle_keys.is_empty());
            assert!(inspected.sapling_nullifiers.is_empty());
            assert!(!inspected.needs_proof());
        }
    }

    #[test]
    fn shielding_into_sapling_is_unverified() {
        for bytes in [V5_SHIELD_TO_SAPLING, SHIELD_TO_SAPLING] {
            let inspected = inspect(bytes);
            assert_eq!(inspected.lane, Lane::Unverified);
            assert!(inspected.bundle_keys.is_empty());
        }
    }

    #[test]
    fn sapling_outputs_alone_are_unverified() {
        let inspected = inspect(SAPLING_OUTPUTS_ONLY);
        assert_eq!(inspected.lane, Lane::Unverified);
        assert!(!inspected.needs_proof());
        assert!(inspected.bundle_keys.is_empty());
    }

    #[test]
    fn sapling_outputs_with_ironwood_are_proven() {
        assert_eq!(inspect(IRONWOOD_TO_SAPLING).lane, Lane::Proven);
    }

    #[test]
    fn one_sapling_spend_is_enough() {
        assert_eq!(inspect(SAPLING_TO_SAPLING).lane, Lane::Proven);
    }

    #[test]
    fn a_real_nu7_migration_verifies_in_the_proven_lane() {
        let inspected = inspect(MAINNET_NU7_MIGRATION);
        assert_eq!(
            inspected.txid.as_deref(),
            Some("0f7de50277a5fa67cbd3f6c9df4e8edfca561879b8784f46356c931300764773")
        );
        assert_eq!(inspected.expiry, Some(3_555_777));
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(inspected.orchard_nullifiers.len(), 2);
        assert!(inspected.verify());
    }

    #[test]
    fn the_orchard_nullifiers_are_read_from_the_orchard_bundle_alone() {
        // One spend padded to two actions; the Ironwood bundle's are not here.
        let inspected = inspect(PROVEN_A);
        assert_eq!(inspected.orchard_nullifiers.len(), 2);
        assert_eq!(
            inspected.orchard_nullifiers,
            inspect(PROVEN_A_RESIGNED).orchard_nullifiers
        );
        let b = inspect(PROVEN_B).orchard_nullifiers;
        assert!(inspected
            .orchard_nullifiers
            .iter()
            .all(|nf| !b.contains(nf)));
    }

    #[test]
    fn zero_filled_proofs_fail() {
        let inspected = inspect(ZERO_PROOF);
        assert_eq!(inspected.lane, Lane::Proven);
        assert!(!inspected.verify());
    }

    #[test]
    fn a_signature_over_the_wrong_sighash_fails() {
        // The proofs are the proven fixture's own; only the signatures are bad.
        let inspected = inspect(PROVEN_A_BAD_SIG);
        assert_eq!(inspected.bundle_keys, inspect(PROVEN_A).bundle_keys);
        assert!(!inspected.verify());
    }

    #[test]
    fn re_signing_keeps_the_bundle_keys() {
        // The attack bundle keys exist for: new bytes from one proof.
        assert_ne!(PROVEN_A, PROVEN_A_RESIGNED);
        let resigned = inspect(PROVEN_A_RESIGNED);
        assert!(resigned.verify());
        assert_eq!(resigned.bundle_keys, inspect(PROVEN_A).bundle_keys);
        assert_ne!(resigned.txid, None);
    }

    #[test]
    fn independent_proofs_have_independent_keys() {
        let a = inspect(PROVEN_A).bundle_keys;
        let b = inspect(PROVEN_B).bundle_keys;
        assert!(a.iter().all(|key| !b.contains(key)));
    }

    #[test]
    fn each_class_lands_in_its_lane() {
        assert_eq!(inspect(&[0x42; 64]).lane, Lane::Unverified);
        assert_eq!(inspect(IRONWOOD_ONLY).lane, Lane::Unverified);
        assert_eq!(inspect(SAPLING_TO_SAPLING).lane, Lane::Proven);
        assert_eq!(inspect(SHIELD_TO_SAPLING).lane, Lane::Unverified);
        let transparent = inspect(TRANSPARENT_ONLY);
        assert_eq!(transparent.lane, Lane::Transparent);
        assert_eq!(transparent.spends.len(), 1);
        assert!(!transparent.needs_proof() && transparent.verify());
    }

    #[test]
    fn a_v7_migration_verifies_with_a_sighash_per_signature() {
        let inspected = inspect(V7_PROVEN_A);
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(inspected.bundle_keys.len(), 2);
        assert_eq!(inspected.orchard_nullifiers.len(), 2);
        assert!(!inspected.underpaid, "it states a 10 000 zat fee");
        assert!(inspected.verify());
    }

    #[test]
    fn a_v7_sapling_spend_verifies_with_a_sighash_per_signature() {
        // Each Sapling spend authorization signature and the Sapling binding
        // signature have their own V7 sighash, apart from the Ironwood ones.
        let tx = Transaction::zcash_deserialize(V7_SAPLING_TO_IRONWOOD).unwrap();
        assert_eq!(tx.version(), 7);
        let inspected = inspect(V7_SAPLING_TO_IRONWOOD);
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(
            inspected.bundle_keys.len(),
            4,
            "an Ironwood bundle, and one key per Sapling description"
        );
        assert_eq!(inspected.sapling_nullifiers.len(), 1);
        assert!(!inspected.underpaid, "it states a 10 000 zat fee");
        assert!(inspected.verify());
    }

    #[test]
    fn a_v7_sapling_bundle_signed_over_one_shared_sighash_fails() {
        let inspected = inspect(V7_SAPLING_TO_IRONWOOD_SHARED_SIG);
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(
            inspected.bundle_keys,
            inspect(V7_SAPLING_TO_IRONWOOD).bundle_keys
        );
        assert!(!inspected.verify());
    }

    #[test]
    fn pq_outputs_count_as_transparent_outputs() {
        // `outputs()` counts the legacy output only. PQ outputs alone keep a
        // shielded transaction in the proven lane: they spend nothing.
        let tx = Transaction::zcash_deserialize(V7_PROVEN_A).unwrap();
        assert_eq!((tx.outputs().len(), tx.pq_output_count()), (1, 1));
        assert_eq!(inspect(V7_PROVEN_A).transparent_outputs, 2);
    }

    #[test]
    fn a_v7_bundle_signed_over_one_shared_sighash_fails() {
        // The V5 and V6 convention: every signature over one digest. V7 gives
        // each action its own, and the binding signature its own.
        let inspected = inspect(V7_PROVEN_A_SHARED_SIG);
        assert_eq!(inspected.lane, Lane::Proven);
        assert_eq!(inspected.bundle_keys, inspect(V7_PROVEN_A).bundle_keys);
        assert!(!inspected.verify());
    }

    /// The PQ input script of a single-key Bonsai spend is about this long
    /// (ZIP 273's worked example is 7 903 bytes for the whole input).
    const BONSAI_SCRIPT_BYTES: usize = 7_800;

    /// `tx` as a V7 transaction on the NU8 branch with one more PQ input
    /// (ZIP 273) of 1 000 zat, its other parts untouched. The fee is what the
    /// balances leave. `tx` must have no legacy transparent inputs.
    fn with_pq_input(tx: &[u8]) -> Vec<u8> {
        use zcash_primitives::transaction::{Transaction as RawTx, TransactionData};
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::{pq, Authorized, Bundle, OutPoint};

        let tx = RawTx::read(tx, BranchId::Nu8)
            .expect("a fixture parses")
            .into_data();
        let (vin, vout, mut pq_vin, pq_vout) = tx
            .transparent_bundle()
            .map(|bundle| {
                (
                    bundle.vin().to_vec(),
                    bundle.vout().to_vec(),
                    bundle.pq_inputs().to_vec(),
                    bundle.pq_outputs().to_vec(),
                )
            })
            .unwrap_or_default();
        assert!(vin.is_empty(), "no legacy inputs, whose values are unknown");
        pq_vin.push(
            pq::Input::new(
                OutPoint::new([1; 32], 0),
                zebra_chain::transparent::Script::new(&[0x51; BONSAI_SCRIPT_BYTES]).into(),
                u32::MAX,
            )
            .expect("not the null outpoint"),
        );
        let out: i64 = vout
            .iter()
            .map(|o| i64::try_from(u64::from(o.value())).unwrap())
            .chain(
                pq_vout
                    .iter()
                    .map(|o| i64::try_from(u64::from(o.value())).unwrap()),
            )
            .sum();
        let mut bytes = Vec::new();
        TransactionData::from_parts_v7_balanced(
            BranchId::Nu8,
            0,
            tx.expiry_height(),
            ZatBalance::from_i64(1_000 - out).unwrap(),
            |_| Some(Zatoshis::const_from_u64(1_000)),
            Zatoshis::ZERO,
            Some(Bundle::from_parts(vin, vout, pq_vin, pq_vout, Authorized)),
            tx.sapling_bundle().cloned(),
            tx.orchard_bundle().cloned(),
            tx.ironwood_bundle().cloned(),
        )
        .expect("the V7 transaction balances")
        .freeze()
        .expect("a V7 transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
        bytes
    }

    #[test]
    fn a_pq_input_keeps_a_shielded_transaction_out_of_the_proven_lane() {
        // ZIP 248 commits every V7 sighash to the spent PQ coins, which only
        // the chain knows. `inputs()` is empty here: only PQ inputs.
        for bytes in [V7_PROVEN_A, V5_SAPLING_TO_SAPLING, SAPLING_TO_IRONWOOD] {
            let bytes = with_pq_input(bytes);
            let tx = Transaction::zcash_deserialize(&bytes[..]).unwrap();
            assert!(tx.inputs().is_empty() && tx.has_transparent_inputs());
            let inspected = inspect(&bytes);
            assert_eq!(inspected.lane, Lane::Unverified);
            assert!(inspected.bundle_keys.is_empty());
            assert!(!inspected.needs_proof());
        }
    }

    /// A transparent-only V7 spend of one PQ coin of 1 000 000 zat, to one
    /// P2PKH output, stating `fee`.
    fn v7_pq_spend(fee: u64) -> Vec<u8> {
        use zcash_primitives::transaction::TransactionData;
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::{pq, Authorized, Bundle, OutPoint, TxOut};

        let input = pq::Input::new(
            OutPoint::new([2; 32], 3),
            zebra_chain::transparent::Script::new(&[0x51; BONSAI_SCRIPT_BYTES]).into(),
            u32::MAX,
        )
        .expect("not the null outpoint");
        let output = TxOut::new(
            Zatoshis::from_u64(1_000_000 - fee).unwrap(),
            zebra_chain::transparent::Script::new(&[0x51]).into(),
        );
        let mut bytes = Vec::new();
        TransactionData::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            ZatBalance::from_i64(i64::try_from(fee).unwrap()).unwrap(),
            |_| Some(Zatoshis::const_from_u64(1_000_000)),
            Zatoshis::ZERO,
            Zatoshis::from_u64(fee).unwrap(),
            Some(Bundle::from_parts(
                vec![],
                vec![output],
                vec![input],
                vec![],
                Authorized,
            )),
            None,
            None,
            None,
        )
        .expect("the V7 transaction balances")
        .freeze()
        .expect("a V7 transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
        bytes
    }

    #[test]
    fn a_pq_spend_is_a_transparent_spend() {
        let inspected = inspect(&v7_pq_spend(100_000));
        assert_eq!(inspected.lane, Lane::Transparent);
        assert_eq!(inspected.spends.len(), 1);
        assert_eq!(inspected.spends[0].index, 3);
        assert_eq!(inspected.shielded_cost, 0);
        // No Bonsai signature is checked, here or anywhere in the hub.
        assert!(!inspected.needs_proof() && inspected.verify());
    }

    #[test]
    fn a_v7_transparent_spend_pays_zip_317_on_its_stated_fee() {
        // Revision 3 (ZIP 273) prices PQ input bytes P at
        // `ceiling((5 * T + P) / 800)` logical actions, legacy bytes T at five
        // times the weight. This single-key Bonsai input is about 7 843 bytes,
        // so 10 actions, 4 000 zat at 400 zat each. zebra-chain 19 divided P by
        // 160 (about 50 actions, 20 000 zat) and refused wallets that pay the
        // real fee.
        let tx = Transaction::zcash_deserialize(&v7_pq_spend(0)[..]).unwrap();
        let conventional = u64::from(zip317::conventional_fee(&tx));
        assert_eq!(conventional, 4_000);

        assert!(inspect(&v7_pq_spend(0)).underpaid);
        assert!(inspect(&v7_pq_spend(conventional - 400)).underpaid);
        let paid = inspect(&v7_pq_spend(conventional));
        assert_eq!(paid.lane, Lane::Transparent);
        assert!(!paid.underpaid);

        // The queue refuses the underpaid one, as for the proven lane.
        let queue = crate::queue::Queue::new();
        assert!(matches!(
            queue.admit(&v7_pq_spend(0), 1_000, 10, 10),
            crate::queue::Admission::Refused(crate::queue::Refusal::Rejected)
        ));
    }

    #[test]
    fn a_v7_transparent_spend_paying_the_revision_3_fee_is_admitted() {
        // What a wallet on zcash_primitives 0.32.0 pays for one single-key
        // Bonsai input: 10 logical actions. 400 zat less is one action short.
        let paid = inspect(&v7_pq_spend(4_000));
        assert_eq!(paid.lane, Lane::Transparent);
        assert!(!paid.underpaid);
        assert!(!paid.breaks_v7_rules);
        assert!(inspect(&v7_pq_spend(3_600)).underpaid);

        let queue = crate::queue::Queue::new();
        assert!(matches!(
            queue.admit(&v7_pq_spend(4_000), 1_000, 10, 10),
            crate::queue::Admission::Admitted { .. }
        ));
        assert!(matches!(
            queue.admit(&v7_pq_spend(3_600), 1_000, 10, 10),
            crate::queue::Admission::Refused(crate::queue::Refusal::Rejected)
        ));
    }

    /// The V7 transaction rules of `zcash_primitives`, for asserting which
    /// rule a test transaction breaks.
    fn v7_rules(bytes: &[u8]) -> Result<(), zcash_primitives::transaction::V7ConsensusError> {
        use zcash_primitives::transaction::Transaction as RawTx;
        use zcash_protocol::consensus::BranchId;

        RawTx::read(bytes, BranchId::Nu8)
            .expect("a test transaction parses")
            .check_v7_consensus_rules()
    }

    /// [`V7_SAPLING_TO_IRONWOOD`] with its values turned around: the Sapling
    /// bundle takes in what it gave out, so value enters the Sapling pool, and
    /// the Ironwood bundle gives out enough to leave the transparent outputs
    /// and the fee as they were. Its
    /// proofs no longer match the values; the hub refuses it before it checks
    /// a proof.
    fn v7_into_sapling() -> Vec<u8> {
        use zcash_primitives::transaction::{Transaction as RawTx, TransactionData};
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::Zatoshis;

        let tx = RawTx::read(V7_SAPLING_TO_IRONWOOD, BranchId::Nu8)
            .expect("a fixture parses")
            .into_data();
        let transparent = tx.transparent_bundle().cloned();
        let paid_out: i64 = transparent
            .iter()
            .inspect(|bundle| assert_eq!(bundle.prevouts().count(), 0))
            .flat_map(|bundle| bundle.output_values())
            .map(|value| i64::try_from(u64::from(value)).unwrap())
            .sum();
        let fee = tx
            .fee_paid(|_| Ok::<_, BalanceError>(None))
            .unwrap()
            .expect("a V7 transaction states its fee");
        let fee = i64::try_from(u64::from(fee)).unwrap();
        let sapling = tx.sapling_bundle().expect("a Sapling spend");
        let out_of_sapling = i64::from(*sapling.value_balance());
        assert!(out_of_sapling > 0);
        let sapling = sapling_crypto::Bundle::from_parts(
            sapling.shielded_spends().to_vec(),
            sapling.shielded_outputs().to_vec(),
            ZatBalance::from_i64(-out_of_sapling).unwrap(),
            *sapling.authorization(),
        )
        .expect("the fixture's descriptions");
        let ironwood = tx
            .ironwood_bundle()
            .cloned()
            .expect("an Ironwood bundle")
            .try_map_value_balance(|_| ZatBalance::from_i64(out_of_sapling + paid_out + fee))
            .unwrap();
        let mut bytes = Vec::new();
        TransactionData::from_parts_v7(
            BranchId::Nu8,
            tx.lock_time(),
            tx.expiry_height(),
            ZatBalance::from_i64(-paid_out).unwrap(),
            |_| None,
            Zatoshis::ZERO,
            Zatoshis::from_u64(u64::try_from(fee).unwrap()).unwrap(),
            transparent,
            Some(sapling),
            None,
            Some(ironwood),
        )
        .expect("the V7 transaction balances")
        .freeze()
        .expect("a V7 transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
        bytes
    }

    #[test]
    fn a_v7_transaction_paying_into_sapling_is_refused() {
        use zcash_primitives::transaction::V7ConsensusError;

        // ZIP 219: from NU8 the Sapling pool balance must be nonnegative. This
        // one would take a proven slot, pays its fee, and dies at the node.
        let bytes = v7_into_sapling();
        assert!(matches!(
            v7_rules(&bytes),
            Err(V7ConsensusError::SaplingPoolBalanceNegative { .. })
        ));
        let inspected = inspect(&bytes);
        assert_eq!(inspected.lane, Lane::Proven);
        assert!(!inspected.underpaid, "the fixture's fee");
        assert!(inspected.breaks_v7_rules);

        let queue = crate::queue::Queue::new();
        assert!(matches!(
            queue.admit(&bytes, 1_000, 10, 10),
            crate::queue::Admission::Refused(crate::queue::Refusal::Rejected)
        ));
    }

    /// A V7 coinbase at the NU8 height that pays 1 000 zat of its subsidy into
    /// one Sapling output (taken from [`SAPLING_OUTPUTS_ONLY`]) and the rest to
    /// one transparent output.
    fn v7_coinbase_into_sapling() -> Vec<u8> {
        use std::collections::BTreeMap;
        use zcash_primitives::transaction::zip248::{
            BundleId, BundleType, BundleVariant, CoinbaseBundle, ValuePoolDeltas,
        };
        use zcash_primitives::transaction::{Transaction as RawTx, TransactionData, TxVersion};
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::{Authorized, Bundle, TxOut};

        const SUBSIDY: i64 = 156_250_000;
        const INTO_SAPLING: i64 = 1_000;
        let source = RawTx::read(SAPLING_OUTPUTS_ONLY, BranchId::Nu8)
            .expect("a fixture parses")
            .into_data();
        let outputs = source.sapling_bundle().expect("Sapling outputs");
        let sapling = sapling_crypto::Bundle::from_parts(
            vec![],
            outputs.shielded_outputs()[..1].to_vec(),
            ZatBalance::from_i64(-INTO_SAPLING).unwrap(),
            *outputs.authorization(),
        )
        .expect("one output");
        let height = BlockHeight::from_u32(3_685_000);
        let coinbase = CoinbaseBundle::from_parts(
            height,
            Zatoshis::from_u64(u64::try_from(SUBSIDY).unwrap()).unwrap(),
            vec![],
            vec![0x51],
            None,
        )
        .expect("a coinbase bundle");
        let miner = SUBSIDY - INTO_SAPLING;
        let transparent = Bundle::from_parts(
            vec![],
            vec![TxOut::new(
                Zatoshis::from_u64(u64::try_from(miner).unwrap()).unwrap(),
                zebra_chain::transparent::Script::new(&[0x51]).into(),
            )],
            vec![],
            vec![],
            Authorized,
        );
        let id = |bundle_type| BundleId::new(bundle_type, BundleVariant::DEFAULT);
        let deltas = ValuePoolDeltas::from_entries([
            (
                id(BundleType::COINBASE),
                coinbase.value_pool_delta(Zatoshis::ZERO),
            ),
            (
                id(BundleType::TRANSPARENT),
                ZatBalance::from_i64(-miner).unwrap(),
            ),
            (
                id(BundleType::SAPLING),
                ZatBalance::from_i64(-INTO_SAPLING).unwrap(),
            ),
        ])
        .unwrap();
        let mut bytes = Vec::new();
        TransactionData::from_parts_with_value_pool_deltas(
            TxVersion::V7,
            BranchId::Nu8,
            0,
            height,
            deltas,
            Some(transparent),
            None,
            Some(sapling),
            None,
            None,
            Some(coinbase),
            BTreeMap::new(),
        )
        .expect("consistent parts")
        .freeze()
        .expect("a V7 transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
        bytes
    }

    #[test]
    fn a_v7_coinbase_with_a_sapling_output_is_refused() {
        use zcash_primitives::transaction::V7ConsensusError;

        // ZIP 219: from NU8 a coinbase has no Sapling outputs.
        let bytes = v7_coinbase_into_sapling();
        assert!(matches!(
            v7_rules(&bytes),
            Err(V7ConsensusError::CoinbaseSaplingOutputs { output_count: 1 })
        ));
        let inspected = inspect(&bytes);
        assert!(inspected.txid.is_some(), "zebra-chain parses it");
        assert!(inspected.breaks_v7_rules);

        let queue = crate::queue::Queue::new();
        assert!(matches!(
            queue.admit(&bytes, 1_000, 10, 10),
            crate::queue::Admission::Refused(crate::queue::Refusal::Rejected)
        ));
    }

    #[test]
    fn valid_v7_transactions_keep_the_v7_rules_and_earlier_ones_are_not_checked() {
        for bytes in [
            V7_PROVEN_A.to_vec(),
            V7_SAPLING_TO_IRONWOOD.to_vec(),
            v7_pq_spend(4_000),
        ] {
            assert_eq!(v7_rules(&bytes), Ok(()));
            assert!(!inspect(&bytes).breaks_v7_rules);
        }
        // Before V7 the rules are not checked, into Sapling (ZIP 219) or not.
        for bytes in [
            PROVEN_A,
            IRONWOOD_TO_SAPLING,
            SHIELD_TO_SAPLING,
            TRANSPARENT_ONLY,
        ] {
            assert!(!inspect(bytes).breaks_v7_rules);
        }
    }

    #[test]
    fn a_payment_into_sapling_is_flagged_in_every_version() {
        // ZIP 219 closes the Sapling pool to new value from NU8 for V4 to V7.
        for bytes in [
            IRONWOOD_TO_SAPLING.to_vec(),
            V5_SHIELD_TO_SAPLING.to_vec(),
            SHIELD_TO_SAPLING.to_vec(),
            v7_into_sapling(),
            v7_coinbase_into_sapling(),
        ] {
            assert!(inspect(&bytes).pays_into_sapling);
        }
        // Value leaving Sapling, or never touching it, is not flagged.
        for bytes in [
            SAPLING_TO_IRONWOOD,
            V5_SAPLING_TO_SAPLING,
            SAPLING_TO_SAPLING,
            V5_SAPLING_DESHIELD,
            SAPLING_DESHIELD,
            V7_SAPLING_TO_IRONWOOD,
            PROVEN_A,
            V7_PROVEN_A,
            TRANSPARENT_ONLY,
        ] {
            assert!(!inspect(bytes).pays_into_sapling);
        }
    }

    #[test]
    fn a_branch_the_block_after_the_flush_does_not_use_is_refused() {
        use crate::queue::{Admission, Queue, Refusal};
        use zebra_chain::parameters::constants::activation_heights::mainnet;
        use zebra_chain::parameters::Network;

        // A flush every 10 blocks: tip `t` publishes at the next multiple of
        // 10 above `t`, and the block after it is the first that can mine it.
        let admit = |bytes: &[u8], tip: u32| {
            Queue::new()
                .judging_branch_on(Some(Network::Mainnet))
                .admit(bytes, tip, 10, 10)
        };
        // PROVEN_A signs for NU6.3, V7_PROVEN_A for NU8, and MAINNET_NU7_MIGRATION for NU7.
        assert_eq!(inspect(PROVEN_A).branch, Some(NetworkUpgrade::Nu6_3));
        assert_eq!(inspect(V7_PROVEN_A).branch, Some(NetworkUpgrade::Nu8));
        assert_eq!(
            inspect(MAINNET_NU7_MIGRATION).branch,
            Some(NetworkUpgrade::Nu7)
        );
        let (nu7, nu8) = (mainnet::NU7.0, mainnet::NU8.0);
        assert_eq!((nu7 % 10, nu8 % 10), (5, 0));

        // NU7 activates at ...405. Tip ...399 publishes at ...400, mined from
        // ...401 under NU6.3. Tip ...400 publishes at ...410, under NU7.
        assert!(matches!(
            admit(PROVEN_A, nu7 - 6),
            Admission::Admitted { .. }
        ));
        assert_eq!(
            admit(PROVEN_A, nu7 - 5),
            Admission::Refused(Refusal::Rejected)
        );

        // NU8 activates at a multiple of 10. At tip NU8 - 5 the next block is
        // NU7's, but the flush at NU8 is mined under NU8: an NU8 transaction is
        // taken and an NU7 one is refused.
        assert!(matches!(
            admit(V7_PROVEN_A, nu8 - 5),
            Admission::Admitted { .. }
        ));
        assert_eq!(
            admit(MAINNET_NU7_MIGRATION, nu8 - 5),
            Admission::Refused(Refusal::Rejected)
        );
        // At tip NU8 - 11 the flush at NU8 - 10 is mined under NU7.
        assert_eq!(
            admit(V7_PROVEN_A, nu8 - 11),
            Admission::Refused(Refusal::Rejected)
        );
        assert_eq!(admit(PROVEN_A, nu8), Admission::Refused(Refusal::Rejected));

        // A queue built by `new`, as on regtest, leaves the branch to the node.
        assert!(matches!(
            Queue::new().admit(PROVEN_A, nu8, 10, 10),
            Admission::Admitted { .. }
        ));
    }

    #[test]
    fn a_payment_into_sapling_is_refused_from_nu8_at_the_next_block() {
        use crate::queue::{Admission, Queue, Refusal};

        // At tip 1 000 the next block is 1 001.
        let admit = |queue: &Queue, bytes: &[u8]| queue.admit(bytes, 1_000, 10, 10);
        let below = Queue::new().closing_sapling_from(Some(1_002));
        assert!(matches!(
            admit(&below, IRONWOOD_TO_SAPLING),
            Admission::Admitted { .. }
        ));
        let from = Queue::new().closing_sapling_from(Some(1_001));
        assert_eq!(
            admit(&from, IRONWOOD_TO_SAPLING),
            Admission::Refused(Refusal::Rejected)
        );
        assert_eq!(
            admit(&from, SHIELD_TO_SAPLING),
            Admission::Refused(Refusal::Rejected)
        );
        // Value out of Sapling is still taken from NU8.
        assert!(matches!(
            admit(&from, SAPLING_TO_IRONWOOD),
            Admission::Admitted { .. }
        ));
        // A queue built by `new` leaves ZIP 219 to the node before V7.
        assert!(matches!(
            admit(&Queue::new(), IRONWOOD_TO_SAPLING),
            Admission::Admitted { .. }
        ));
    }

    #[test]
    fn zip_219_starts_at_nu8() {
        use crate::config::Network;
        use crate::queue::nu8_activation;

        assert_eq!(nu8_activation(Network::Mainnet), Some(3_685_000));
        assert_eq!(nu8_activation(Network::Testnet), Some(4_726_000));
        assert_eq!(nu8_activation(Network::Regtest), None);
    }

    #[test]
    fn a_transparent_spend_before_v7_is_never_underpaid() {
        // Its fee needs the prevouts, which only the chain has.
        let inspected = inspect(TRANSPARENT_ONLY);
        assert_eq!(inspected.lane, Lane::Transparent);
        assert!(!inspected.underpaid);
    }

    /// `tx` with one transparent input added, its shielded data untouched. A V5
    /// transaction stays V5.
    pub(crate) fn with_transparent_input(tx: &[u8]) -> Vec<u8> {
        use zcash_primitives::transaction::{Transaction as RawTx, TransactionData, TxVersion};
        use zcash_protocol::consensus::BranchId;
        use zcash_transparent::bundle::{Authorized, Bundle, OutPoint, TxIn};

        // The branch id argument only matters for V4 and older.
        let tx = RawTx::read(tx, BranchId::Nu6_3)
            .expect("a fixture parses")
            .into_data();
        let (mut vin, vout) = tx
            .transparent_bundle()
            .map(|bundle| (bundle.vin().to_vec(), bundle.vout().to_vec()))
            .unwrap_or_default();
        vin.push(TxIn::from_parts(
            OutPoint::new([1; 32], 0),
            zebra_chain::transparent::Script::new(&[]).into(),
            u32::MAX,
        ));
        let transparent = Bundle::from_legacy_parts(vin, vout, Authorized);
        let mut bytes = Vec::new();
        let data = if tx.version() == TxVersion::V5 {
            TransactionData::from_parts(
                TxVersion::V5,
                tx.consensus_branch_id(),
                tx.lock_time(),
                tx.expiry_height(),
                Some(transparent),
                None,
                tx.sapling_bundle().cloned(),
                tx.orchard_bundle().cloned(),
            )
            .expect("a V5 transaction balances")
        } else {
            TransactionData::from_parts_v6(
                tx.consensus_branch_id(),
                tx.lock_time(),
                tx.expiry_height(),
                Some(transparent),
                tx.sapling_bundle().cloned(),
                tx.orchard_bundle().cloned(),
                tx.ironwood_bundle().cloned(),
            )
        };
        data.freeze()
            .expect("a V5 or V6 transaction builds")
            .write(&mut bytes)
            .expect("writing to a Vec cannot fail");
        bytes
    }

    /// A 64-byte V5 transaction with one transparent output and no input.
    /// It parses, no lane prices it, and it costs nothing to forge: free junk
    /// for the unverified lane. `seed` is its value, and tells two apart.
    pub(crate) fn unpriced(seed: u32) -> Vec<u8> {
        use zcash_primitives::transaction::{TransactionData, TxVersion};
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::{Authorized, Bundle, TxOut};
        use zebra_chain::transparent::Script;

        let transparent = Bundle::from_legacy_parts(
            vec![],
            vec![TxOut::new(
                Zatoshis::from_u64(u64::from(seed)).expect("a u32 is below the money cap"),
                Script::new(&[0x51; 30]).into(),
            )],
            Authorized,
        );
        let mut bytes = Vec::new();
        TransactionData::from_parts(
            TxVersion::V5,
            BranchId::Nu6_3,
            0,
            BlockHeight::from_u32(0),
            Some(transparent),
            None,
            None,
            None,
        )
        .expect("a V5 transaction builds")
        .freeze()
        .expect("a V5 transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
        bytes
    }

    #[test]
    fn an_unpriced_transaction_parses_into_the_unverified_lane() {
        let bytes = unpriced(7);
        assert_eq!(bytes.len(), 64, "queue tests count on this size");
        let inspected = inspect(&bytes);
        assert!(inspected.parsed());
        assert_eq!(inspected.lane, Lane::Unverified);
        assert_eq!(inspected.expiry, None);
        assert_eq!(inspected.shielded_cost, 0);
        assert!(inspected.bundle_keys.is_empty() && !inspected.needs_proof());
        assert_ne!(inspect(&unpriced(8)).txid, inspected.txid);
    }

    #[test]
    fn a_transparent_input_keeps_a_valid_bundle_out_of_the_proven_lane() {
        // The sighash would need the prevout, so the signatures cannot be
        // checked, and the proofs alone do not bind the bundle to these bytes.
        let inspected = inspect(&with_transparent_input(PROVEN_A));
        assert_eq!(inspected.lane, Lane::Unverified);
        assert!(inspected.bundle_keys.is_empty());
        assert!(!inspected.needs_proof());
    }

    /// `tx` with an extra transparent output equal to its miner fee so the
    /// resulting transaction pays 0 zatoshis.
    fn with_zero_fee(tx_bytes: &[u8]) -> Vec<u8> {
        use zcash_primitives::transaction::{Transaction as RawTx, TransactionData};
        use zcash_protocol::consensus::BranchId;
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::{Authorized, Bundle, TxOut};

        let parsed = Transaction::zcash_deserialize(tx_bytes).expect("fixture parses");
        let fee: i64 = parsed
            .value_balance(&HashMap::<OutPoint, Utxo>::new())
            .expect("no transparent inputs")
            .remaining_transaction_value()
            .expect("non-negative fee")
            .into();
        assert!(fee > 0, "fixture must pay a positive fee");

        let tx = RawTx::read(tx_bytes, BranchId::Nu6_3)
            .expect("fixture parses")
            .into_data();
        let (vin, mut vout) = tx
            .transparent_bundle()
            .map(|bundle| (bundle.vin().to_vec(), bundle.vout().to_vec()))
            .unwrap_or_default();
        vout.push(TxOut::new(
            Zatoshis::from_u64(u64::try_from(fee).expect("positive")).expect("valid zatoshis"),
            zebra_chain::transparent::Script::new(&[]).into(),
        ));
        let transparent = Bundle::from_legacy_parts(vin, vout, Authorized);
        let mut bytes = Vec::new();
        TransactionData::from_parts_v6(
            tx.consensus_branch_id(),
            tx.lock_time(),
            tx.expiry_height(),
            Some(transparent),
            tx.sapling_bundle().cloned(),
            tx.orchard_bundle().cloned(),
            tx.ironwood_bundle().cloned(),
        )
        .freeze()
        .expect("V6 transaction builds")
        .write(&mut bytes)
        .expect("writing to Vec cannot fail");
        bytes
    }

    #[test]
    fn underpaid_proven_candidate_is_refused_at_admission() {
        assert!(!inspect(PROVEN_A).underpaid);
        assert!(!inspect(MAINNET_NU7_MIGRATION).underpaid);

        let zero_fee = with_zero_fee(PROVEN_A);
        let inspected = inspect(&zero_fee);
        assert_eq!(inspected.lane, Lane::Proven);
        assert!(inspected.underpaid);

        let queue = crate::queue::Queue::new();
        assert!(matches!(
            queue.admit(&zero_fee, 1_000, 10, 10),
            crate::queue::Admission::Refused(crate::queue::Refusal::Rejected)
        ));
    }

    #[test]
    fn the_zip_218_cost_counts_every_shielded_part() {
        // Counted with the accessors: Sapling spends, Sapling outputs, Orchard
        // actions, Ironwood actions, JoinSplits.
        for (bytes, counts) in [
            (PROVEN_A, [0, 0, 2, 2, 0]),
            (PROVEN_B, [0, 0, 2, 2, 0]),
            (MAINNET_NU7_MIGRATION, [0, 0, 2, 2, 0]),
            (SAPLING_TO_IRONWOOD, [1, 2, 0, 2, 0]),
            (IRONWOOD_TO_SAPLING, [0, 2, 0, 2, 0]),
            (SAPLING_TO_SAPLING, [1, 2, 0, 0, 0]),
            (V5_SAPLING_DESHIELD, [1, 2, 0, 0, 0]),
            (SAPLING_OUTPUTS_ONLY, [0, 2, 0, 0, 0]),
        ] {
            let tx = Transaction::zcash_deserialize(bytes).unwrap();
            assert_eq!(
                [
                    tx.sapling_spends_count(),
                    tx.sapling_outputs().count(),
                    tx.orchard_actions().count(),
                    tx.ironwood_actions().count(),
                    tx.joinsplit_count(),
                ],
                counts
            );
            let sum = counts[..4].iter().sum::<usize>() + 2 * counts[4];
            assert_eq!(inspect(bytes).shielded_cost, u32::try_from(sum).unwrap());
        }
    }

    #[test]
    fn unparseable_and_transparent_bytes_cost_nothing() {
        let mut padded = PROVEN_A.to_vec();
        padded.extend_from_slice(&[0; 16]);
        for bytes in [&[0x42; 64][..], &padded, TRANSPARENT_ONLY] {
            assert_eq!(inspect(bytes).shielded_cost, 0);
        }
    }

    #[test]
    fn only_one_whole_transaction_is_parsed() {
        let mut padded = PROVEN_A.to_vec();
        padded.push(0);
        for bytes in [&[0x42; 64][..], &[0xff; 64], &[0x05], &padded] {
            assert!(!inspect(bytes).parsed());
        }
        for bytes in [PROVEN_A, TRANSPARENT_ONLY, SAPLING_OUTPUTS_ONLY] {
            assert!(inspect(bytes).parsed());
        }
    }

    #[test]
    fn trailing_bytes_are_unverified_whatever_precedes_them() {
        let mut padded = PROVEN_A.to_vec();
        padded.extend_from_slice(&[0; 16]);
        let inspected = inspect(&padded);
        assert_eq!(inspected.lane, Lane::Unverified);
        assert!(inspected.bundle_keys.is_empty());
        // The prefix's txid names other bytes, and its expiry is not theirs.
        assert_eq!(inspected.txid, None);
        assert_eq!(inspected.expiry, None);
        assert_eq!(inspected.transparent_outputs, 0);
    }
}
