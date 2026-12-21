//! Sapling spend descriptions signed again in a new order share their keys
//! with the first order, so after a burn the reordered bundle is refused too.
//!
//! One bundle of two real Groth16 spends against a two-leaf tree is signed in
//! two orders. Order A is admitted, held over one flush, and burned on a due
//! `Anchor`. Order B, the same proofs in a new order, is then refused.

use std::io::Cursor;
use std::sync::Arc;

use incrementalmerkletree::{Hashable, Level, Position};
use rand010::rng;
use sapling_crypto::{
    builder::{Builder, BundleType},
    circuit::{OutputParameters, SpendParameters},
    note_encryption::Zip212Enforcement,
    value::NoteValue,
    zip32::ExtendedSpendingKey,
    Anchor, MerklePath, Node, Rseed,
};
use zcash_primitives::transaction::{Authorized, TransactionData};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::ZatBalance;
use zebra_chain::serialization::ZcashDeserialize;
use zebra_chain::transaction::{HashType, Transaction};

use zero_indexer_hub::admission::{self, Lane};
use zero_indexer_hub::queue::{Admission, Queue, Refusal};

type Sapling = sapling_crypto::Bundle<sapling_crypto::bundle::Authorized, ZatBalance>;
type Unsigned = sapling_crypto::Bundle<
    sapling_crypto::builder::InProgress<
        sapling_crypto::builder::Proven,
        sapling_crypto::builder::Unsigned,
    >,
    ZatBalance,
>;

const N: u32 = 20;
const MARGIN: u32 = 4;

fn tx_bytes(sapling: Sapling) -> Vec<u8> {
    let data = TransactionData::<Authorized>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        BlockHeight::from_u32(0),
        None,
        Some(sapling),
        None,
        None,
    );
    let mut bytes = Vec::new();
    data.freeze().unwrap().write(&mut bytes).unwrap();
    bytes
}

fn sighash(bytes: &[u8]) -> [u8; 32] {
    let tx = Transaction::zcash_deserialize(&mut Cursor::new(bytes)).unwrap();
    let nu = tx.network_upgrade().unwrap();
    tx.sighash(
        nu,
        HashType::ALL,
        Arc::new(Vec::new()),
        Arc::new(Vec::new()),
        None,
    )
    .unwrap()
    .0
}

/// Two spends of fake notes at positions 0 and 1 of a two-leaf tree, proven
/// once. The anchor is on no chain.
fn two_spend_bundle(extsk: &ExtendedSpendingKey) -> Unsigned {
    let (spend, output) = wagyu_zcash_parameters::load_sapling_parameters();
    let spend = SpendParameters::read(&spend[..], false).unwrap();
    let output = OutputParameters::read(&output[..], false).unwrap();
    let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
    let (_, address) = extsk.default_address();
    let notes: Vec<_> = [1u8, 2]
        .iter()
        .map(|seed| {
            address.create_note(
                NoteValue::from_raw(100_000),
                Rseed::AfterZip212([*seed; 32]),
            )
        })
        .collect();
    let leaves: Vec<Node> = notes.iter().map(|n| Node::from_cmu(&n.cmu())).collect();
    let path = |pos: usize| {
        let mut auth = vec![leaves[1 - pos]];
        auth.extend((1..32u8).map(|level| Node::empty_root(Level::from(level))));
        MerklePath::from_parts(auth, Position::from(pos as u64)).unwrap()
    };
    let anchor = Anchor::from(path(0).root(leaves[0]));
    assert_eq!(anchor, Anchor::from(path(1).root(leaves[1])));
    let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, anchor);
    for (pos, note) in notes.into_iter().enumerate() {
        builder.add_spend(fvk.clone(), note, path(pos)).unwrap();
    }
    builder
        .add_output(None, address, NoteValue::from_raw(190_000), [0; 512])
        .unwrap();
    let (bundle, _) = builder
        .build::<SpendParameters, OutputParameters, _, ZatBalance>(
            std::slice::from_ref(extsk),
            rng(),
        )
        .unwrap()
        .unwrap();
    bundle.create_proofs(&spend, &output, rng(), ())
}

/// The bundle with its spends in reverse order. The proofs are the same bytes.
fn reversed(bundle: &Unsigned) -> Unsigned {
    let mut spends = bundle.shielded_spends().to_vec();
    spends.reverse();
    Unsigned::from_parts(
        spends,
        bundle.shielded_outputs().to_vec(),
        *bundle.value_balance(),
        bundle.authorization().clone(),
    )
    .unwrap()
}

/// The transaction bytes, signed over their own sighash.
fn signed(bundle: &Unsigned, extsk: &ExtendedSpendingKey) -> Vec<u8> {
    let ask = extsk.expsk().ask().clone();
    let placeholder = bundle
        .clone()
        .apply_signatures(rng(), [0; 32], std::slice::from_ref(&ask))
        .unwrap();
    let sighash = sighash(&tx_bytes(placeholder));
    tx_bytes(
        bundle
            .clone()
            .apply_signatures(rng(), sighash, &[ask])
            .unwrap(),
    )
}

fn proof_bytes(bytes: &[u8]) -> Vec<Vec<u8>> {
    let tx = zcash_primitives::transaction::Transaction::read(bytes, BranchId::Nu6_3).unwrap();
    let mut proofs: Vec<Vec<u8>> = tx
        .sapling_bundle()
        .unwrap()
        .shielded_spends()
        .iter()
        .map(|spend| spend.zkproof().to_vec())
        .collect();
    proofs.sort();
    proofs
}

#[test]
fn reordered_sapling_spends_are_refused_after_the_burn() {
    let extsk = ExtendedSpendingKey::master(&[91; 32]).unwrap();
    let unsigned = two_spend_bundle(&extsk);
    let order_a = signed(&unsigned, &extsk);
    let order_b = signed(&reversed(&unsigned), &extsk);

    // Same proofs, same nullifiers, same keys in another order.
    assert_eq!(proof_bytes(&order_a), proof_bytes(&order_b));
    let (a, b) = (admission::inspect(&order_a), admission::inspect(&order_b));
    assert!(b.verify(), "the reordered bundle is itself valid");
    let mut na = a.sapling_nullifiers.clone();
    let mut nb = b.sapling_nullifiers.clone();
    na.sort();
    nb.sort();
    assert_eq!(na, nb, "the same two notes");
    assert_ne!(a.bundle_keys, b.bundle_keys, "keys reflect spend order");
    let (mut ka, mut kb) = (a.bundle_keys.clone(), b.bundle_keys.clone());
    ka.sort();
    kb.sort();
    assert_eq!(ka, kb, "a new order keeps the description keys");

    let q = Queue::new();

    // 1. A is admitted to the proven lane; B holds the same proofs, so it is
    // a duplicate of A.
    assert!(matches!(
        q.admit(&order_a, 100, N, MARGIN),
        Admission::Admitted { .. }
    ));
    assert!(matches!(
        q.admit(&order_b, 100, N, MARGIN),
        Admission::Duplicate { .. }
    ));

    // 2. Flush 1: unanimous Anchor, not yet due. Marked and requeued.
    let (batch, flight) = q.begin_flight(100, None);
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].lane(), Lane::Proven);
    assert!(!q.anchor_due(&batch[0], 100, true));
    q.note_anchor(&batch, 100);
    let requeued = flight.requeue(batch, 100, N, MARGIN);
    drop(flight);
    assert_eq!(requeued.held, 1, "A holds window 2 with no new submission");

    // 3. Flush 2: the Anchor is due. A is burned and its notes are released.
    let (batch, flight) = q.begin_flight(101, None);
    assert!(q.anchor_due(&batch[0], 101, true));
    q.burn_anchor(&batch);
    drop(flight);
    assert_eq!(q.len(), 0);

    // 4. A is burned, and so is B: the same proofs in a new order.
    assert_eq!(
        q.admit(&order_a, 101, N, MARGIN),
        Admission::Refused(Refusal::Rejected)
    );
    assert_eq!(
        q.admit(&order_b, 101, N, MARGIN),
        Admission::Refused(Refusal::Rejected)
    );
}

struct ConstRng(u8);

impl rand010::TryRng for ConstRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes([self.0; 4]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes([self.0; 8]))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        dest.fill(self.0);
        Ok(())
    }
}

const FEE: u64 = 10_000;

/// A proven bundle of `dup_spends` copies of one note of [`FEE`], drawn from
/// `seed`, and `dup_outputs` copies of one zero-value output. Each spend pays
/// the ZIP 317 fee for two logical actions.
fn proven_bundle(
    extsk: &ExtendedSpendingKey,
    seed: u8,
    dup_spends: usize,
    dup_outputs: usize,
) -> Unsigned {
    let (spend, output) = wagyu_zcash_parameters::load_sapling_parameters();
    let spend = SpendParameters::read(&spend[..], false).unwrap();
    let output = OutputParameters::read(&output[..], false).unwrap();
    let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
    let (_, address) = extsk.default_address();
    let note = address.create_note(NoteValue::from_raw(FEE), Rseed::AfterZip212([seed; 32]));
    let leaf = Node::from_cmu(&note.cmu());
    let auth: Vec<Node> = (0..32u8)
        .map(|level| Node::empty_root(Level::from(level)))
        .collect();
    let path = MerklePath::from_parts(auth, Position::from(0u64)).unwrap();
    let anchor = Anchor::from(path.root(leaf));
    let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, anchor);
    for _ in 0..dup_spends {
        builder
            .add_spend(fvk.clone(), note.clone(), path.clone())
            .unwrap();
    }
    for _ in 0..dup_outputs {
        builder
            .add_output(None, address, NoteValue::from_raw(0), [0; 512])
            .unwrap();
    }
    let (bundle, _) = builder
        .build::<SpendParameters, OutputParameters, _, ZatBalance>(
            std::slice::from_ref(extsk),
            ConstRng(0x42),
        )
        .unwrap()
        .unwrap();
    bundle.create_proofs(&spend, &output, rng(), ())
}

fn duplicate_bundle(extsk: &ExtendedSpendingKey, dup_spends: usize, dup_outputs: usize) -> Vec<u8> {
    signed(&proven_bundle(extsk, 7, dup_spends, dup_outputs), extsk)
}

#[test]
fn repeated_sapling_spend_in_one_bundle_is_refused() {
    let extsk = ExtendedSpendingKey::master(&[92; 32]).unwrap();
    let bytes = duplicate_bundle(&extsk, 2, 0);
    let inspected = admission::inspect(&bytes);
    assert_eq!(inspected.lane, Lane::Proven);
    assert_eq!(inspected.bundle_keys[0], inspected.bundle_keys[1]);
    assert!(!inspected.verify());
    let q = Queue::new();
    assert_eq!(
        q.admit(&bytes, 100, N, MARGIN),
        Admission::Refused(Refusal::Rejected)
    );
}

#[test]
fn repeated_sapling_output_in_one_bundle_is_refused() {
    let extsk = ExtendedSpendingKey::master(&[93; 32]).unwrap();
    let bytes = duplicate_bundle(&extsk, 1, 2);
    let inspected = admission::inspect(&bytes);
    assert_eq!(inspected.lane, Lane::Proven);
    assert_eq!(inspected.bundle_keys.len(), 3);
    assert_eq!(inspected.bundle_keys[1], inspected.bundle_keys[2]);
    assert!(!inspected.verify());
    let q = Queue::new();
    assert_eq!(
        q.admit(&bytes, 100, N, MARGIN),
        Admission::Refused(Refusal::Rejected)
    );
}

/// An output proven once, reused with a fresh spend. The output's key is the
/// same in both bundles, so the copy is a duplicate while the original is held
/// and refused after its burn.
#[test]
fn output_reused_with_fresh_spend_is_duplicate_then_refused() {
    let extsk = ExtendedSpendingKey::master(&[94; 32]).unwrap();
    let original = proven_bundle(&extsk, 7, 1, 1);
    let fresh_spend = proven_bundle(&extsk, 8, 1, 0);
    let reused = Unsigned::from_parts(
        fresh_spend.shielded_spends().to_vec(),
        original.shielded_outputs().to_vec(),
        *fresh_spend.value_balance(),
        fresh_spend.authorization().clone(),
    )
    .unwrap();
    let order_a = signed(&original, &extsk);
    let order_b = signed(&reused, &extsk);

    let (a, b) = (admission::inspect(&order_a), admission::inspect(&order_b));
    assert!(a.verify(), "the original is valid");
    assert!(
        b.bundle_keys.contains(&a.bundle_keys[1]),
        "the reused output keeps its key"
    );

    let q = Queue::new();
    assert!(matches!(
        q.admit(&order_a, 100, N, MARGIN),
        Admission::Admitted { .. }
    ));
    // The copy's signature is not valid, so only the output key can make it a
    // duplicate: it is answered before verification, with the held txid.
    assert_eq!(
        q.admit(&order_b, 100, N, MARGIN),
        Admission::Duplicate {
            txid: a.txid.clone()
        }
    );

    // Flush 1: unanimous Anchor, not yet due. Marked and requeued.
    let (batch, flight) = q.begin_flight(100, None);
    assert_eq!(batch.len(), 1);
    assert!(!q.anchor_due(&batch[0], 100, true));
    q.note_anchor(&batch, 100);
    let requeued = flight.requeue(batch, 100, N, MARGIN);
    drop(flight);
    assert_eq!(requeued.held, 1);

    // Flush 2: the Anchor is due. The original is burned, and its output key
    // with it.
    let (batch, flight) = q.begin_flight(101, None);
    assert!(q.anchor_due(&batch[0], 101, true));
    q.burn_anchor(&batch);
    drop(flight);
    assert_eq!(q.len(), 0);

    assert_eq!(
        q.admit(&order_b, 101, N, MARGIN),
        Admission::Refused(Refusal::Rejected)
    );
}
