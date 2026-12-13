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
//! * [`Lane::Unverified`]: everything the hub cannot price. Bytes that do not
//!   parse (REVIEW #5 still queues them), a transaction from a circuit era this
//!   build has no key for, Sapling outputs with no spend and no Halo2 bundle,
//!   an Orchard or Sapling transaction with transparent inputs
//!   (ZIP 244 commits its shielded sighash to every prevout's amount and
//!   script, which only the chain knows), and a class an honest shim never
//!   sends.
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
use zcash_protocol::value::ZatBalance;
use zebra_chain::parameters::NetworkUpgrade;
use zebra_chain::serialization::ZcashDeserialize;
use zebra_chain::transaction::{zip317, HashType, Transaction, UnminedTx};
use zebra_chain::transparent::OutPoint;

/// The verifying key for the NU6.3 Action circuit, which every Orchard and
/// Ironwood bundle from NU6.3 onward commits to (`zebra-consensus`'s
/// `orchard_v6_verifier`).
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

/// The bundles of a [`Lane::Proven`] candidate, held until [`Inspected::verify`].
struct Pending {
    orchard: Option<OrchardBundle>,
    ironwood: Option<OrchardBundle>,
    sapling: Option<SaplingBundle>,
    sighash: [u8; 32],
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
    /// The outpoints a [`Lane::Transparent`] spend consumes.
    pub spends: Vec<OutPoint>,
    /// How many transparent outputs the transaction has: how many second legs
    /// it could fund.
    pub transparent_outputs: usize,
    /// The ZIP 218 shielded cost: Sapling spends and outputs, Orchard and
    /// Ironwood actions, and two per JoinSplit. 0 when the bytes do not parse.
    pub shielded_cost: u32,
    /// `true` when a [`Lane::Proven`] candidate fails `zebra-chain`'s ZIP 317
    /// mempool fee checks. Checked before proof verification.
    pub underpaid: bool,
    pending: Option<Pending>,
}

impl Inspected {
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
        for bundle in pending.orchard.iter().chain(&pending.ironwood) {
            if batch.add_bundle(bundle, pending.sighash).is_err() {
                return false;
            }
        }
        if !batch.validate(rand010::rng()) {
            return false;
        }
        let Some(sapling) = &pending.sapling else {
            return true;
        };
        // A key that failed to load verifies nothing.
        let Ok((spend_vk, output_vk)) = &*SAPLING_VERIFYING_KEYS else {
            return false;
        };
        // A present bundle has one or more descriptions, so this always queues
        // its binding signature and the Groth16 batch has work.
        let mut batch = sapling_crypto::BatchValidator::new();
        batch.check_bundle(sapling.clone(), pending.sighash)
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
    inspected.transparent_outputs = tx.outputs().len();
    inspected.shielded_cost = shielded_cost(&tx);

    if tx.has_orchard_shielded_data() || tx.has_sapling_shielded_data() {
        if let Some(pending) = prove_candidate(&tx) {
            inspected.bundle_keys = pending
                .orchard
                .iter()
                .chain(&pending.ironwood)
                .map(bundle_key)
                .chain(pending.sapling.iter().flat_map(sapling_description_keys))
                .collect();
            inspected.orchard_nullifiers = pending
                .orchard
                .iter()
                .flat_map(|bundle| bundle.actions().iter())
                .map(|action| action.nullifier().to_bytes())
                .collect();
            inspected.ironwood_nullifiers = pending
                .ironwood
                .iter()
                .flat_map(|bundle| bundle.actions().iter())
                .map(|action| action.nullifier().to_bytes())
                .collect();
            inspected.sapling_nullifiers = pending
                .sapling
                .iter()
                .flat_map(|bundle| bundle.shielded_spends())
                .map(|spend| spend.nullifier().0)
                .collect();
            inspected.lane = Lane::Proven;
            inspected.underpaid = !passes_zip317(tx, tx_bytes.len());
            inspected.pending = Some(pending);
        }
    } else if is_transparent_only_spend(&tx) {
        inspected.lane = Lane::Transparent;
        inspected.spends = tx.spent_outpoints().collect();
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
        // The NU6.3 circuit, which `VERIFYING_KEY` is built for.
        Nu6_3 | Nu7 => {}
        #[cfg(zcash_unstable = "zfuture")]
        ZFuture => {}
    }
    // A transparent input commits the shielded sighash to its prevout, which
    // only the chain knows. Without the sighash nothing binds the proofs to
    // this transaction, so such a transaction gets no proven slot.
    if !tx.inputs().is_empty() {
        return None;
    }
    let sighasher = tx.sighasher(nu, Arc::new(Vec::new())).ok()?;
    let sighash = sighasher.sighash(HashType::ALL, None).0;
    let pending = Pending {
        orchard: sighasher.orchard_bundle(),
        ironwood: sighasher.ironwood_bundle(),
        sapling: sighasher.sapling_bundle(),
        sighash,
    };
    // An output-only Sapling proof needs no note, so it is the cheapest proof
    // to make: it buys a proven slot only next to a Halo2 bundle.
    let halo2 = pending.orchard.is_some() || pending.ironwood.is_some();
    let sapling_spends = pending
        .sapling
        .as_ref()
        .is_some_and(|bundle| !bundle.shielded_spends().is_empty());
    (halo2 || sapling_spends).then_some(pending)
}

/// Whether a [`Lane::Proven`] candidate (which has no transparent inputs)
/// passes `zebra-chain`'s ZIP 317 mempool fee checks.
fn passes_zip317(tx: Transaction, tx_bytes_len: usize) -> bool {
    let Ok(vb) = tx.value_balance(&HashMap::new()) else {
        return false;
    };
    let Ok(miner_fee) = vb.remaining_transaction_value() else {
        return false;
    };
    let unmined = UnminedTx::from(Arc::new(tx));
    let unpaid = zip317::unpaid_actions(&unmined, miner_fee);
    zip317::mempool_checks(unpaid, miner_fee, tx_bytes_len).is_ok()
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

/// The ZIP 218 shielded cost of `tx`. A JoinSplit costs two, the Sprout
/// weight in zebra's global block budget. Saturating, so a hostile count
/// cannot wrap.
fn shielded_cost(tx: &Transaction) -> u32 {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    count(tx.sapling_spends_count())
        .saturating_add(count(tx.sapling_outputs().count()))
        .saturating_add(count(tx.orchard_actions().count()))
        .saturating_add(count(tx.ironwood_actions().count()))
        // v4 is refused and v5/v6 carry no JoinSplits, so this is 0 on
        // everything this hub admits. The weight stays because ZIP 218 counts 2.
        .saturating_add(count(tx.joinsplit_count()).saturating_mul(2))
}

/// The shim's second arm, verbatim: the transaction spends a transparent output
/// and has transparent parts only.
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
        let mut transparent = tx.transparent_bundle().cloned().unwrap_or(Bundle {
            vin: vec![],
            vout: vec![],
            authorization: Authorized,
        });
        transparent.vin.push(TxIn::from_parts(
            OutPoint::new([1; 32], 0),
            zebra_chain::transparent::Script::new(&[]).into(),
            u32::MAX,
        ));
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
            .value_balance(&HashMap::new())
            .expect("no transparent inputs")
            .remaining_transaction_value()
            .expect("non-negative fee")
            .into();
        assert!(fee > 0, "fixture must pay a positive fee");

        let tx = RawTx::read(tx_bytes, BranchId::Nu6_3)
            .expect("fixture parses")
            .into_data();
        let mut transparent = tx.transparent_bundle().cloned().unwrap_or(Bundle {
            vin: vec![],
            vout: vec![],
            authorization: Authorized,
        });
        transparent.vout.push(TxOut::new(
            Zatoshis::from_u64(u64::try_from(fee).expect("positive")).expect("valid zatoshis"),
            zebra_chain::transparent::Script::new(&[]).into(),
        ));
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
