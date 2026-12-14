//! Builds the Sapling fixtures: V5 and V6 transactions with real Groth16 proofs,
//! and the two embedded Sapling verifying keys.
//!
//! Each Sapling spend spends a fake note of 100 000 zat, against the anchor of
//! a one-leaf tree the generator builds itself. The proof verifies; the anchor
//! is on no chain, which is the node's to judge. The Ironwood spend follows the
//! Orchard pattern in `proven_fixtures.rs`.
//!
//! The shim fixtures go to `shim/tests/fixtures/`, the hub fixtures to
//! `hub/tests/fixtures/`, and the verifying keys to `hub/src/`. The hub tests
//! read the shim fixtures from there.
//!
//! * `v6_sapling_to_ironwood`: Sapling spend, Ironwood output of 50 000 zat,
//!   and one P2PKH output of 40 000 zat.
//! * `v6_ironwood_to_sapling`: Ironwood spend, Sapling output of 50 000 zat,
//!   and the same P2PKH output.
//! * `v5_sapling_to_sapling`, `v6_sapling_to_sapling`: Sapling spend, Sapling
//!   output of 90 000 zat.
//! * `v5_sapling_deshield`, `v6_sapling_deshield`: Sapling spend, P2PKH output
//!   of 90 000 zat.
//! * `v5_shield_to_sapling`, `v6_shield_to_sapling`: one transparent input and
//!   a Sapling output of 90 000 zat. The signatures are over a placeholder
//!   sighash, because the real one needs the prevout.
//! * `v6_sapling_outputs_only`: a Sapling output of 50 000 zat and no other
//!   part.
//! * `v6_sapling_to_ironwood_resigned`: the same bundles under fresh
//!   signatures.
//! * `v6_sapling_to_ironwood_bad_sig`: the same bundles signed over `[0; 32]`.
//! * `v6_sapling_to_ironwood_bad_proof`: the spend proof of an independent
//!   bundle in place of the real one. The sighash excludes proofs, so the
//!   signatures stay valid and only the Groth16 check fails.
//! * `v7_sapling_to_ironwood`: the `v6_sapling_to_ironwood` shape as a V7
//!   transaction (ZIP 248) on the NU8 branch, with an explicit 10 000 zat fee
//!   and each Sapling spend, Ironwood action and binding signature over its
//!   own V7 sighash.
//! * `v7_sapling_to_ironwood_shared_sig`: the same bundles with every Sapling
//!   signature over the Sapling binding sighash, the V5 and V6 convention,
//!   and the Ironwood signatures correct.
//!
//! The builder pads each Sapling bundle to two outputs with dummy outputs.
//! All use `BranchId::Nu6_3` and no expiry, the same as the Orchard fixtures.
//!
//! To regenerate the committed fixtures and keys:
//!
//! ```text
//! ZIH_WRITE_FIXTURES=1 cargo test --test sapling_fixtures -- --ignored
//! ```

use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use incrementalmerkletree::{Hashable, Level, Position};
use orchard::{
    builder::{Builder as OrchardBuilder, BundleType as OrchardBundleType},
    bundle::BundleVersion,
    circuit::{OrchardCircuitVersion, ProvingKey},
    keys::{FullViewingKey, Scope, SpendAuthorizingKey as OrchardAsk, SpendingKey},
    note::ExtractedNoteCommitment,
    tree::{MerkleHashOrchard, MerklePath as OrchardPath},
    value::NoteValue as OrchardValue,
    Anchor as OrchardAnchor,
};
use rand010::rng;
use sapling_crypto::{
    builder::{Builder, BundleType},
    circuit::{OutputParameters, SpendParameters},
    note_encryption::Zip212Enforcement,
    value::NoteValue,
    zip32::ExtendedSpendingKey,
    Anchor, MerklePath, Node, PaymentAddress, Rseed,
};
use zcash_primitives::transaction::{Authorized, TransactionData, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::{ZatBalance, Zatoshis};
use zebra_chain::serialization::ZcashDeserialize;
use zebra_chain::transaction::{HashType, Transaction};

type Sapling = sapling_crypto::Bundle<sapling_crypto::bundle::Authorized, ZatBalance>;
type Orchard = orchard::Bundle<orchard::bundle::Authorized, ZatBalance>;
type Unsigned = sapling_crypto::Bundle<
    sapling_crypto::builder::InProgress<
        sapling_crypto::builder::Proven,
        sapling_crypto::builder::Unsigned,
    >,
    ZatBalance,
>;

struct Params {
    spend: SpendParameters,
    output: OutputParameters,
    orchard: ProvingKey,
}

/// The transparent parts: an optional input, and optional P2PKH outputs.
fn transparent(
    input: bool,
    outputs: &[u64],
) -> Option<zcash_transparent::bundle::Bundle<zcash_transparent::bundle::Authorized, Zatoshis>> {
    use zcash_transparent::bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut};
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend_from_slice(&[9; 20]);
    p2pkh.extend_from_slice(&[0x88, 0xac]);
    let vin = if input {
        vec![TxIn::from_parts(
            OutPoint::new([1; 32], 0),
            zebra_chain::transparent::Script::new(&[]).into(),
            u32::MAX,
        )]
    } else {
        vec![]
    };
    let vout = outputs
        .iter()
        .map(|value| {
            TxOut::new(
                Zatoshis::const_from_u64(*value),
                zebra_chain::transparent::Script::new(&p2pkh).into(),
            )
        })
        .collect::<Vec<_>>();
    (!vin.is_empty() || !vout.is_empty()).then(|| Bundle::from_legacy_parts(vin, vout, Authorized))
}

/// The bytes of one transaction. `v5` selects the V5 format, which has no
/// Ironwood bundle.
fn tx_bytes(
    v5: bool,
    input: bool,
    outputs: &[u64],
    sapling: Option<Sapling>,
    ironwood: Option<Orchard>,
) -> Vec<u8> {
    let transparent = transparent(input, outputs);
    let data = if v5 {
        assert!(ironwood.is_none(), "V5 has no Ironwood bundle");
        TransactionData::<Authorized>::from_parts(
            TxVersion::V5,
            BranchId::Nu6_3,
            0,
            BlockHeight::from_u32(0),
            transparent,
            None,
            sapling,
            None,
        )
        .expect("a V5 transaction balances")
    } else {
        TransactionData::<Authorized>::from_parts_v6(
            BranchId::Nu6_3,
            0,
            BlockHeight::from_u32(0),
            transparent,
            sapling,
            None,
            ironwood,
        )
    };
    let mut bytes = Vec::new();
    data.freeze()
        .expect("the transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
    bytes
}

/// The shielded sighash, as zebra-chain computes it for the hub.
fn sighash(bytes: &[u8]) -> [u8; 32] {
    let tx = Transaction::zcash_deserialize(&mut Cursor::new(bytes)).expect("zebra parses it");
    let nu = tx
        .network_upgrade()
        .expect("V5 and V6 carry their branch id");
    tx.sighash(
        nu,
        HashType::ALL,
        Arc::new(Vec::new()),
        Arc::new(Vec::new()),
        None,
    )
    .expect("no transparent inputs, so no prevouts are needed")
    .0
}

/// A Sapling key and its default address.
fn sapling_key(seed: u8) -> (ExtendedSpendingKey, PaymentAddress) {
    let extsk = ExtendedSpendingKey::master(&[seed; 32]).expect("a valid master key");
    let (_, address) = extsk.default_address();
    (extsk, address)
}

/// A proven, unsigned Sapling bundle. `spend` spends a fake note of 100 000
/// zat at position 0 of a one-leaf tree. `outputs` are new notes to the same
/// key.
fn sapling_bundle(params: &Params, seed: u8, spend: bool, outputs: &[u64]) -> Unsigned {
    let (extsk, address) = sapling_key(seed);
    let fvk = extsk.to_diversifiable_full_viewing_key().fvk().clone();
    let note = address.create_note(NoteValue::from_raw(100_000), Rseed::AfterZip212([seed; 32]));
    let path = MerklePath::from_parts(
        (0..32u8)
            .map(|level| Node::empty_root(Level::from(level)))
            .collect(),
        Position::from(0u64),
    )
    .expect("depth 32");
    let anchor = if spend {
        Anchor::from(path.root(Node::from_cmu(&note.cmu())))
    } else {
        Anchor::empty_tree()
    };
    let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, anchor);
    if spend {
        builder
            .add_spend(fvk, note, path)
            .expect("the path matches the anchor");
    }
    for value in outputs {
        builder
            .add_output(None, address, NoteValue::from_raw(*value), [0; 512])
            .expect("a valid output");
    }
    let (bundle, _) = builder
        .build::<SpendParameters, OutputParameters, _, ZatBalance>(&[extsk], rng())
        .expect("the bundle builds")
        .expect("the bundle is non-empty");
    bundle.create_proofs(&params.spend, &params.output, rng(), ())
}

fn sapling_ask(seed: u8) -> sapling_crypto::keys::SpendAuthorizingKey {
    sapling_key(seed).0.expsk().ask().clone()
}

/// A proven, unsigned Ironwood bundle: one spend of a fake note of 100 000 zat
/// (when `spend`) or one output of 50 000 zat.
fn ironwood_bundle(
    params: &Params,
    seed: u8,
    spend: bool,
) -> orchard::Bundle<
    orchard::builder::InProgress<orchard::circuit::Proof, orchard::builder::Unauthorized>,
    ZatBalance,
> {
    let sk = SpendingKey::from_bytes([seed; 32]).expect("a valid spending key");
    let fvk = FullViewingKey::from(&sk);
    let recipient = fvk.address_at(0u32, Scope::External);
    let empty_tree: OrchardAnchor = MerkleHashOrchard::empty_root(Level::from(32)).into();
    let builder = if spend {
        // A bundle with outputs only mints the note to spend: its output,
        // decrypted, is the note. It needs no proof.
        let mut mint = OrchardBuilder::new(
            OrchardBundleType::DEFAULT,
            BundleVersion::ironwood_v3(),
            BundleVersion::ironwood_v3().default_flags(),
            empty_tree,
        )
        .expect("default flags suit the Ironwood pool");
        mint.add_output(None, recipient, OrchardValue::from_raw(100_000), [0; 512])
            .expect("outputs are enabled");
        let (mint, meta) = mint
            .build::<i64>(rng())
            .expect("the bundle builds")
            .expect("the bundle is non-empty");
        let (note, _, _) = mint
            .decrypt_output_with_key(
                meta.output_action_index(0).expect("output 0 exists"),
                &fvk.to_ivk(Scope::External),
            )
            .expect("the recipient decrypts its own output");
        let cmx: ExtractedNoteCommitment = note.commitment().into();
        let path = OrchardPath::from_parts(
            0,
            std::array::from_fn(|level| {
                MerkleHashOrchard::empty_root(Level::from(u8::try_from(level).expect("depth 32")))
            }),
        );
        let mut builder = OrchardBuilder::new(
            OrchardBundleType::DEFAULT,
            BundleVersion::ironwood_v3(),
            BundleVersion::ironwood_v3().default_flags(),
            path.root(cmx),
        )
        .expect("default flags suit the Ironwood pool");
        builder
            .add_spend(fvk, note, path)
            .expect("the path matches the anchor");
        builder
    } else {
        let mut builder = OrchardBuilder::new(
            OrchardBundleType::DEFAULT,
            BundleVersion::ironwood_v3(),
            BundleVersion::ironwood_v3().default_flags(),
            empty_tree,
        )
        .expect("default flags suit the Ironwood pool");
        builder
            .add_output(None, recipient, OrchardValue::from_raw(50_000), [0; 512])
            .expect("outputs are enabled");
        builder
    };
    let (bundle, _) = builder
        .build::<ZatBalance>(rng())
        .expect("the bundle builds")
        .expect("the bundle is non-empty");
    bundle
        .create_proof(&params.orchard, rng())
        .expect("the proof builds")
}

/// A V7 bundle's signature messages: one per Sapling spend or Orchard-protocol
/// action, and the binding signature's.
type V7Messages = (Vec<[u8; 32]>, [u8; 32]);

/// The Sapling and Ironwood sighashes of a V7 transaction, as zebra-chain
/// computes them for the hub. They exclude every signature (ZIP 248).
fn v7_sighashes(bytes: &[u8]) -> (V7Messages, V7Messages) {
    let tx = Transaction::zcash_deserialize(&mut Cursor::new(bytes)).expect("zebra parses it");
    let nu = tx.network_upgrade().expect("V7 carries its branch id");
    let sighasher = tx
        .sighasher(nu, Arc::new(Vec::new()), Arc::new(Vec::new()))
        .expect("no transparent inputs, so no coins are needed");
    let plain = |(each, binding): (Vec<zebra_chain::transaction::SigHash>, _)| {
        let binding: zebra_chain::transaction::SigHash = binding;
        (each.into_iter().map(|s| s.0).collect(), binding.0)
    };
    (
        plain(sighasher.v7_sapling_sighashes().expect("a Sapling bundle")),
        plain(
            sighasher
                .v7_ironwood_sighashes()
                .expect("an Ironwood bundle"),
        ),
    )
}

/// One transaction shape, signed over the real sighash.
struct Shape {
    v5: bool,
    input: bool,
    outputs: Vec<u64>,
    sapling: Option<(Unsigned, Option<u8>)>,
    ironwood: Option<(
        orchard::Bundle<
            orchard::builder::InProgress<orchard::circuit::Proof, orchard::builder::Unauthorized>,
            ZatBalance,
        >,
        Option<u8>,
    )>,
}

impl Shape {
    /// The bytes with every signature over `sighash`.
    fn sign(&self, sighash: [u8; 32]) -> Vec<u8> {
        let sapling = self.sapling.as_ref().map(|(bundle, seed)| {
            let keys: Vec<_> = seed.iter().map(|seed| sapling_ask(*seed)).collect();
            bundle
                .clone()
                .apply_signatures(rng(), sighash, &keys)
                .expect("the spend's key signs")
        });
        let ironwood = self.ironwood.as_ref().map(|(bundle, seed)| {
            let keys: Vec<_> = seed
                .iter()
                .map(|seed| {
                    OrchardAsk::from(&SpendingKey::from_bytes([*seed; 32]).expect("a valid key"))
                })
                .collect();
            bundle
                .clone()
                .apply_signatures(rng(), sighash, &keys)
                .expect("the spend's key signs")
        });
        tx_bytes(self.v5, self.input, &self.outputs, sapling, ironwood)
    }

    /// The V7 bytes on the NU8 branch, each signature over its own message.
    /// The fee is what the balances leave. Only for a shape with Sapling and
    /// Ironwood bundles and no transparent input.
    fn sign_v7(&self, sapling: &V7Messages, ironwood: &V7Messages) -> Vec<u8> {
        assert!(!self.input, "the V7 balance needs no prevouts");
        let (sapling_bundle, sapling_seed) = self.sapling.as_ref().expect("a Sapling bundle");
        let (ironwood_bundle, ironwood_seed) = self.ironwood.as_ref().expect("an Ironwood bundle");
        let sapling_keys: Vec<_> = sapling_seed.iter().map(|seed| sapling_ask(*seed)).collect();
        let ironwood_keys: Vec<_> = ironwood_seed
            .iter()
            .map(|seed| {
                OrchardAsk::from(&SpendingKey::from_bytes([*seed; 32]).expect("a valid key"))
            })
            .collect();
        let sapling_signed = sapling_bundle
            .clone()
            .apply_signatures_with_sighashes(rng(), &sapling.0, sapling.1, &sapling_keys)
            .expect("the spend's key signs");
        let ironwood_signed = ironwood_bundle
            .clone()
            .apply_signatures_with_sighashes(rng(), &ironwood.0, ironwood.1, &ironwood_keys)
            .expect("the spend's key signs");
        let out: i64 = self
            .outputs
            .iter()
            .map(|v| i64::try_from(*v).expect("fits"))
            .sum();
        let mut bytes = Vec::new();
        TransactionData::<Authorized>::from_parts_v7_balanced(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            ZatBalance::from_i64(-out).expect("in range"),
            |_| None,
            Zatoshis::ZERO,
            transparent(false, &self.outputs),
            Some(sapling_signed),
            None,
            Some(ironwood_signed),
        )
        .expect("the V7 transaction balances")
        .freeze()
        .expect("a V7 transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
        bytes
    }

    /// `[well signed, Sapling signed over its binding sighash alone]` in V7.
    /// The second has good Ironwood signatures, so only Sapling can fail it.
    fn signed_v7(&self) -> [Vec<u8>; 2] {
        let spends = self
            .sapling
            .as_ref()
            .map_or(0, |(bundle, _)| bundle.shielded_spends().len());
        let actions = self
            .ironwood
            .as_ref()
            .map_or(0, |(bundle, _)| bundle.actions().len());
        let placeholder = |n: usize| -> V7Messages { (vec![[0; 32]; n], [0; 32]) };
        let (sapling, ironwood) =
            v7_sighashes(&self.sign_v7(&placeholder(spends), &placeholder(actions)));
        let proven = self.sign_v7(&sapling, &ironwood);
        assert_eq!(v7_sighashes(&proven), (sapling.clone(), ironwood.clone()));
        let shared =
            |(each, binding): &V7Messages| -> V7Messages { (vec![*binding; each.len()], *binding) };
        [proven, self.sign_v7(&shared(&sapling), &ironwood)]
    }

    /// `[well signed, re-signed]`. A shape with a transparent input is signed
    /// over `[0; 32]` twice: its real sighash needs the prevout.
    fn signed(&self) -> [Vec<u8>; 2] {
        if self.input {
            return [self.sign([0; 32]), self.sign([0; 32])];
        }
        // The sighash excludes proofs and signatures (ZIP 244), so a copy
        // signed over a placeholder yields it.
        let real = sighash(&self.sign([0; 32]));
        let proven = self.sign(real);
        let resigned = self.sign(real);
        assert_eq!(sighash(&proven), real);
        assert_ne!(proven, resigned, "fresh signatures change the bytes");
        [proven, resigned]
    }
}

/// The verifying key at the front of a Groth16 parameters file: six curve
/// points, the count of `ic` points, and the `ic` points
/// (`groth16::VerifyingKey::write`).
fn verifying_key(params: &[u8]) -> &[u8] {
    const G1: usize = 96;
    const G2: usize = 192;
    let fixed = 3 * G1 + 3 * G2;
    let ic = u32::from_be_bytes(params[fixed..fixed + 4].try_into().expect("four bytes"));
    &params[..fixed + 4 + G1 * usize::try_from(ic).expect("a small count")]
}

#[test]
#[ignore = "writes fixtures and keys, run explicitly with ZIH_WRITE_FIXTURES=1"]
fn regenerate_fixtures() {
    assert!(
        std::env::var_os("ZIH_WRITE_FIXTURES").is_some(),
        "set ZIH_WRITE_FIXTURES=1 to confirm overwriting the committed fixtures"
    );
    let (spend, output) = wagyu_zcash_parameters::load_sapling_parameters();
    let params = Params {
        spend: SpendParameters::read(&spend[..], false).expect("the spend parameters read"),
        output: OutputParameters::read(&output[..], false).expect("the output parameters read"),
        orchard: ProvingKey::build(OrchardCircuitVersion::PostNu6_3),
    };

    let sapling_to_ironwood = Shape {
        v5: false,
        input: false,
        outputs: vec![40_000],
        sapling: Some((sapling_bundle(&params, 11, true, &[]), Some(11))),
        ironwood: Some((ironwood_bundle(&params, 11, false), None)),
    };
    let ironwood_to_sapling = Shape {
        v5: false,
        input: false,
        outputs: vec![40_000],
        sapling: Some((sapling_bundle(&params, 12, false, &[50_000]), None)),
        ironwood: Some((ironwood_bundle(&params, 12, true), Some(12))),
    };
    let sapling_to_sapling = |v5, seed| Shape {
        v5,
        input: false,
        outputs: vec![],
        sapling: Some((sapling_bundle(&params, seed, true, &[90_000]), Some(seed))),
        ironwood: None,
    };
    let deshield = |v5, seed| Shape {
        v5,
        input: false,
        outputs: vec![90_000],
        sapling: Some((sapling_bundle(&params, seed, true, &[]), Some(seed))),
        ironwood: None,
    };
    let shield = |v5, seed| Shape {
        v5,
        input: true,
        outputs: vec![],
        sapling: Some((sapling_bundle(&params, seed, false, &[90_000]), None)),
        ironwood: None,
    };
    let outputs_only = Shape {
        v5: false,
        input: false,
        outputs: vec![],
        sapling: Some((sapling_bundle(&params, 19, false, &[50_000]), None)),
        ironwood: None,
    };

    let [s2i, s2i_resigned] = sapling_to_ironwood.signed();
    let [s2i_v7, s2i_v7_shared_sig] = sapling_to_ironwood.signed_v7();
    let s2i_bad_sig = sapling_to_ironwood.sign([0; 32]);

    // The spend proof of an independent bundle, under the real bundle's
    // signatures.
    let other = sapling_bundle(&params, 20, true, &[])
        .apply_signatures(rng(), [0; 32], &[sapling_ask(20)])
        .expect("the spend's key signs");
    let other_proof = *other.shielded_spends()[0].zkproof();
    let s2i_bad_proof = {
        let tx = zcash_primitives::transaction::Transaction::read(&s2i[..], BranchId::Nu6_3)
            .expect("the fixture parses")
            .into_data();
        let sapling = tx
            .sapling_bundle()
            .cloned()
            .expect("a Sapling bundle")
            .map_authorization(
                other_proof,
                |proof, _| *proof,
                |_, proof| proof,
                |_, sig| sig,
                |_, auth| auth,
            );
        let mut bytes = Vec::new();
        TransactionData::<Authorized>::from_parts_v6(
            tx.consensus_branch_id(),
            tx.lock_time(),
            tx.expiry_height(),
            tx.transparent_bundle().cloned(),
            Some(sapling),
            None,
            tx.ironwood_bundle().cloned(),
        )
        .freeze()
        .expect("the transaction builds")
        .write(&mut bytes)
        .expect("writing to a Vec cannot fail");
        bytes
    };
    assert_eq!(
        sighash(&s2i_bad_proof),
        sighash(&s2i),
        "proofs are outside the sighash"
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let shim = root.join("../shim/tests/fixtures");
    let hub = root.join("tests/fixtures");
    let write = |dir: &Path, name: &str, bytes: &[u8]| {
        std::fs::write(dir.join(format!("{name}.bin")), bytes).expect("fixture written");
    };
    write(&shim, "v6_sapling_to_ironwood", &s2i);
    write(
        &shim,
        "v6_ironwood_to_sapling",
        &ironwood_to_sapling.signed()[0],
    );
    write(
        &shim,
        "v5_sapling_to_sapling",
        &sapling_to_sapling(true, 13).signed()[0],
    );
    write(
        &shim,
        "v6_sapling_to_sapling",
        &sapling_to_sapling(false, 14).signed()[0],
    );
    write(
        &shim,
        "v5_sapling_deshield",
        &deshield(true, 15).signed()[0],
    );
    write(
        &shim,
        "v6_sapling_deshield",
        &deshield(false, 16).signed()[0],
    );
    write(&shim, "v5_shield_to_sapling", &shield(true, 17).signed()[0]);
    write(
        &shim,
        "v6_shield_to_sapling",
        &shield(false, 18).signed()[0],
    );
    write(&shim, "v6_sapling_outputs_only", &outputs_only.signed()[0]);
    write(&hub, "v6_sapling_to_ironwood_resigned", &s2i_resigned);
    write(&hub, "v6_sapling_to_ironwood_bad_sig", &s2i_bad_sig);
    write(&hub, "v6_sapling_to_ironwood_bad_proof", &s2i_bad_proof);
    write(&hub, "v7_sapling_to_ironwood", &s2i_v7);
    write(
        &hub,
        "v7_sapling_to_ironwood_shared_sig",
        &s2i_v7_shared_sig,
    );

    let src = root.join("src");
    std::fs::write(src.join("sapling-spend.vk"), verifying_key(&spend)).expect("key written");
    std::fs::write(src.join("sapling-output.vk"), verifying_key(&output)).expect("key written");
}
