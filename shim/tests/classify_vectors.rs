//! Byte-vector tests for the turnstile classifier.
//!
//! These run against committed wire bytes, with no test-only zebra-chain
//! features involved: bytes in, verdict out, exactly as the shim sees them on
//! the SendTransaction path. `classify_generated.rs` regenerates equivalent
//! transactions in memory and is the tripwire for these fixtures going stale.
//!
//! The six V6 fixtures were produced by the generator in
//! `classify_generated.rs` (see the `regenerate_fixtures` note there). Those
//! with a shielded bundle are not reproducible byte-for-byte, because the dummy
//! action inside is entropy-seeded, so they are captured once and committed.
//! What the classifier reads is whether an Orchard bundle is present, or whether
//! the transaction is a transparent-only spend; the balances are evidence.

use zero_indexer_shim::classify::{classify, classify_with_evidence, Class};

/// V6 with an Orchard bundle, value balance +250_000 (value LEAVING Orchard),
/// and an Ironwood bundle at -240_000 (value ENTERING Ironwood). The shape the
/// classifier was originally written for.
const V6_MIGRATION: &[u8] = include_bytes!("fixtures/v6_migration.bin");

/// V6, the same transaction with both balances negated: value entering Orchard,
/// leaving Ironwood.
///
/// This shape is **consensus-invalid after NU6.3** and cannot appear on chain:
/// a transaction-level rule forbids new value entering the Orchard pool, so
/// `orchard_vb >= 0` holds for every post-activation transaction.
///
/// It is kept as a probe that the predicate has NO directionality left in it.
/// Under the old exit predicate this fixture pinned that the sign of the balance
/// decided the verdict; under Zooko's widened rule the sign decides nothing, and
/// the same bytes now pin the opposite property: Orchard actions are present, so
/// it is diverted.
const V6_REVERSE: &[u8] = include_bytes!("fixtures/v6_reverse.bin");

/// V6 with an Orchard bundle and NO Ironwood bundle: Orchard value balance
/// +250_000, Ironwood 0. An Orchard withdrawal to transparent or Sapling.
const V6_ORCHARD_ONLY: &[u8] = include_bytes!("fixtures/v6_orchard_only.bin");

/// V6 with an Orchard bundle whose value balance is exactly ZERO, alongside an
/// Ironwood bundle at -240_000: the internal shuffle whose fee was paid from
/// another pool. The gap Zooko's ruling closes.
const V6_ORCHARD_ZERO: &[u8] = include_bytes!("fixtures/v6_orchard_zero.bin");

/// V6 with an Ironwood bundle at -240_000 and NO Orchard bundle at all:
/// ordinary commerce in the new pool, shielding value into Ironwood.
const V6_IRONWOOD_ONLY: &[u8] = include_bytes!("fixtures/v6_ironwood_only.bin");

/// V6 with transparent parts only, spending one prevout to one P2PKH output: the
/// shape of the second transaction of a TEX payment.
const V6_TRANSPARENT_ONLY: &[u8] = include_bytes!("fixtures/v6_transparent_only.bin");

/// A real mainnet V4 coinbase transaction. Transparent only, pre-V6, so it
/// carries no Orchard bundle, and its one input is a coinbase input, so it
/// spends nothing: a genuine pass-through.
const V4_COINBASE_HEX: &str = "0400008085202f89010000000000000000000000000000000000000000000000000000000000000000ffffffff0503b0e72100ffffffff04e8bbe60e000000001976a914ba92ff06081d5ff6542af8d3b2d209d29ba6337c88ac40787d010000000017a914931fec54c1fea86e574462cc32013f5400b891298738c94d010000000017a914c7a4285ed7aed78d8c0e28d7f1839ccb4046ab0c87286bee000000000017a914d45cb1adffb5215a42720532a076f02c7c778c908700000000b0e721000000000000000000000000";

/// A real mainnet migration from block 3,555,662, after NU7: V6 on the NU7
/// branch ID, two Orchard actions at +715_003 and an Ironwood bundle at -695_003.
const MAINNET_NU7_MIGRATION: &[u8] = include_bytes!("fixtures/mainnet_nu7_migration.bin");

/// A real mainnet transaction from block 3,543,405, the first under NU7: V6 on
/// the NU7 branch ID with an Ironwood bundle and nothing else.
const MAINNET_NU7_IRONWOOD_ONLY: &[u8] = include_bytes!("fixtures/mainnet_nu7_ironwood_only.bin");

// The Sapling fixtures carry real proofs. The hub's `tests/sapling_fixtures.rs`
// builds them.

/// V6: a Sapling spend into an Ironwood output and a P2PKH output.
const V6_SAPLING_TO_IRONWOOD: &[u8] = include_bytes!("fixtures/v6_sapling_to_ironwood.bin");
/// V6: an Ironwood spend into a Sapling output and a P2PKH output.
const V6_IRONWOOD_TO_SAPLING: &[u8] = include_bytes!("fixtures/v6_ironwood_to_sapling.bin");
/// V5 and V6: a Sapling spend into a Sapling output.
const V5_SAPLING_TO_SAPLING: &[u8] = include_bytes!("fixtures/v5_sapling_to_sapling.bin");
const V6_SAPLING_TO_SAPLING: &[u8] = include_bytes!("fixtures/v6_sapling_to_sapling.bin");
/// V5 and V6: a Sapling spend into a P2PKH output.
const V5_SAPLING_DESHIELD: &[u8] = include_bytes!("fixtures/v5_sapling_deshield.bin");
const V6_SAPLING_DESHIELD: &[u8] = include_bytes!("fixtures/v6_sapling_deshield.bin");
/// V5 and V6: a transparent input into a Sapling output.
const V5_SHIELD_TO_SAPLING: &[u8] = include_bytes!("fixtures/v5_shield_to_sapling.bin");
const V6_SHIELD_TO_SAPLING: &[u8] = include_bytes!("fixtures/v6_shield_to_sapling.bin");
/// V6: a Sapling output and no other part.
const V6_SAPLING_OUTPUTS_ONLY: &[u8] = include_bytes!("fixtures/v6_sapling_outputs_only.bin");

/// Asserts that `bytes` is a `Migration` on the Sapling arm alone, with the
/// given Sapling counts.
fn assert_sapling_migration(bytes: &[u8], version: &str, spends: usize, outputs: usize) {
    let evidence = classify_with_evidence(bytes);
    println!("{evidence:?}");
    assert_eq!(evidence.class, Class::Migration);
    assert_eq!(evidence.version, version);
    assert_eq!(evidence.orchard_actions, 0, "no Orchard bundle");
    assert!(!evidence.transparent_only);
    assert_eq!(evidence.sapling_spends, spends);
    assert_eq!(evidence.sapling_outputs, outputs);
    assert!(evidence.error.is_none());
    assert!(evidence.class.treat_as_migration());
}

// Each Sapling bundle has two or more outputs: the builder pads it with dummy
// outputs.

#[test]
fn a_sapling_spend_into_ironwood_is_a_migration() {
    assert_sapling_migration(V6_SAPLING_TO_IRONWOOD, "V6", 1, 2);
}

#[test]
fn an_ironwood_spend_into_sapling_is_a_migration() {
    assert_sapling_migration(V6_IRONWOOD_TO_SAPLING, "V6", 0, 2);
}

#[test]
fn a_sapling_to_sapling_payment_is_a_migration() {
    assert_sapling_migration(V5_SAPLING_TO_SAPLING, "V5", 1, 2);
    assert_sapling_migration(V6_SAPLING_TO_SAPLING, "V6", 1, 2);
}

#[test]
fn a_sapling_deshield_is_a_migration() {
    assert_sapling_migration(V5_SAPLING_DESHIELD, "V5", 1, 2);
    assert_sapling_migration(V6_SAPLING_DESHIELD, "V6", 1, 2);
}

#[test]
fn shielding_into_sapling_is_a_migration() {
    assert_sapling_migration(V5_SHIELD_TO_SAPLING, "V5", 0, 2);
    assert_sapling_migration(V6_SHIELD_TO_SAPLING, "V6", 0, 2);
}

#[test]
fn sapling_outputs_alone_are_a_migration() {
    assert_sapling_migration(V6_SAPLING_OUTPUTS_ONLY, "V6", 0, 2);
}

#[test]
fn v6_orchard_actions_into_ironwood_is_a_migration() {
    let evidence = classify_with_evidence(V6_MIGRATION);
    println!("{evidence:?}");

    assert_eq!(evidence.class, Class::Migration);
    assert_eq!(evidence.version, "V6");
    // The predicate, read off the real parsed bundle.
    assert_eq!(evidence.orchard_actions, 1, "Orchard actions are present");
    // Evidence only. Neither the amount nor where it went gates the verdict;
    // both are logged so an operator can read the line.
    assert_eq!(evidence.orchard_vb, 250_000);
    assert_eq!(evidence.ironwood_vb, -240_000);
    assert_eq!(evidence.len, V6_MIGRATION.len());
    assert!(evidence.error.is_none());
    assert!(evidence.class.treat_as_migration());
}

/// Direction probe on a consensus-invalid shape, see [`V6_REVERSE`].
#[test]
fn the_direction_of_the_orchard_balance_does_not_change_the_verdict() {
    let evidence = classify_with_evidence(V6_REVERSE);
    println!("{evidence:?}");

    // Same fixture, opposite sign, same verdict. This is the flip Zooko's
    // ruling makes: an implementation that still read the sign, or that read the
    // balance at all, would classify this as a PassThrough and fail here.
    assert_eq!(evidence.class, Class::Migration);
    assert_eq!(evidence.version, "V6");
    assert_eq!(evidence.orchard_actions, 1);
    assert_eq!(evidence.orchard_vb, -250_000, "value entering Orchard");
    assert_eq!(evidence.ironwood_vb, 240_000);
    assert!(evidence.class.treat_as_migration());
}

#[test]
fn orchard_actions_without_an_ironwood_bundle_are_a_migration() {
    let evidence = classify_with_evidence(V6_ORCHARD_ONLY);
    println!("{evidence:?}");

    // The destination is not part of the rule. Value left Orchard and there is
    // no Ironwood bundle at all, so it went to transparent or to Sapling, which
    // leaks exactly the same "this IP controls legacy Orchard funds".
    assert_eq!(evidence.class, Class::Migration);
    assert_eq!(evidence.version, "V6");
    assert_eq!(evidence.orchard_actions, 1);
    assert_eq!(evidence.orchard_vb, 250_000, "value LEFT Orchard");
    assert_eq!(
        evidence.ironwood_vb, 0,
        "no Ironwood bundle, and it does not matter"
    );
    assert!(evidence.class.treat_as_migration());
}

#[test]
fn zero_orchard_value_balance_with_orchard_actions_is_a_migration() {
    let evidence = classify_with_evidence(V6_ORCHARD_ZERO);
    println!("{evidence:?}");

    // THE GAP ZOOKO'S RULING CLOSES, pinned on committed bytes.
    //
    // A transaction must pay a fee, and unless it is paid from another pool the
    // fee comes out of Orchard, so most internal shuffling already showed
    // orchard_vb > 0. The one that slipped through the old exit predicate was
    // the shuffle whose fee is paid from a DIFFERENT pool: Orchard actions
    // present, legacy notes spent, nullifiers published, and orchard_vb == 0.
    // The shim used to hand that to the operator's indexer in the clear.
    assert_eq!(evidence.class, Class::Migration);
    assert_eq!(evidence.version, "V6");
    assert_eq!(evidence.orchard_vb, 0, "no value left the Orchard pool");
    assert_eq!(
        evidence.orchard_actions, 1,
        "and the actions divert it anyway"
    );
    assert!(evidence.class.treat_as_migration());
}

#[test]
fn an_ironwood_only_transaction_is_a_pass_through() {
    let evidence = classify_with_evidence(V6_IRONWOOD_ONLY);
    println!("{evidence:?}");

    // The boundary that keeps the rule from swallowing ordinary commerce. The
    // widening stops at Orchard on purpose: Orchard is the legacy, closing pool
    // whose users already expect slowness, while Ironwood is where ordinary
    // time-sensitive payments will live. No Orchard bundle, so it is forwarded.
    assert_eq!(evidence.class, Class::PassThrough);
    assert_eq!(evidence.version, "V6");
    assert_eq!(evidence.orchard_actions, 0, "no Orchard bundle at all");
    assert_eq!(evidence.sapling_spends + evidence.sapling_outputs, 0);
    assert_eq!(evidence.orchard_vb, 0);
    assert_eq!(evidence.ironwood_vb, -240_000, "value entering Ironwood");
    assert!(!evidence.class.treat_as_migration());
}

#[test]
fn a_real_nu7_migration_is_a_migration() {
    let evidence = classify_with_evidence(MAINNET_NU7_MIGRATION);
    println!("{evidence:?}");

    assert!(
        !evidence.is_unrecognised_branch(),
        "the NU7 branch ID is known"
    );
    assert_eq!(evidence.class, Class::Migration);
    assert_eq!(evidence.version, "V6");
    assert_eq!(evidence.orchard_actions, 2);
    assert_eq!(evidence.orchard_vb, 715_003);
    assert_eq!(evidence.ironwood_vb, -695_003);
    assert_eq!(evidence.expiry_height, Some(3_555_777));
    assert_eq!(evidence.len, MAINNET_NU7_MIGRATION.len());
    assert!(evidence.error.is_none());
}

#[test]
fn a_real_nu7_ironwood_only_transaction_is_a_pass_through() {
    let evidence = classify_with_evidence(MAINNET_NU7_IRONWOOD_ONLY);
    println!("{evidence:?}");

    // On a parser that predates NU7 this is unparseable. A shim with a hub
    // diverted it then, so every ordinary send went to the hub, and refuses it
    // now.
    assert!(
        !evidence.is_unrecognised_branch(),
        "the NU7 branch ID is known"
    );
    assert_eq!(evidence.class, Class::PassThrough);
    assert_eq!(evidence.version, "V6");
    assert_eq!(evidence.orchard_actions, 0, "no Orchard bundle at all");
    assert_eq!(
        evidence.sapling_spends + evidence.sapling_outputs,
        0,
        "no Sapling data"
    );
    assert_eq!(evidence.ironwood_vb, 20_000, "the fee leaves Ironwood");
    assert_eq!(evidence.expiry_height, Some(3_543_525));
    assert!(evidence.error.is_none());
}

#[test]
fn a_real_nu7_migration_gets_its_txid_for_the_wallet() {
    // An empty txid here is what a mixnet wallet was handed as a success.
    assert_eq!(
        zero_indexer_shim::nym::local_txid(MAINNET_NU7_MIGRATION),
        "0f7de50277a5fa67cbd3f6c9df4e8edfca561879b8784f46356c931300764773"
    );
}

#[test]
fn a_transparent_only_spend_is_a_migration() {
    let evidence = classify_with_evidence(V6_TRANSPARENT_ONLY);
    println!("{evidence:?}");

    // The second leg of a TEX payment names the first by its prevout, so it is
    // diverted on its shape. The second arm, pinned on committed bytes.
    assert_eq!(evidence.class, Class::Migration);
    assert_eq!(evidence.version, "V6");
    assert!(evidence.transparent_only);
    assert_eq!(evidence.orchard_actions, 0, "no Orchard bundle at all");
    assert_eq!(evidence.inputs, 1);
    assert_eq!(evidence.outputs, 1);
    assert!(evidence.error.is_none());
    assert!(evidence.class.treat_as_migration());
}

#[test]
fn transparent_pre_v6_is_pass_through() {
    // Real mainnet bytes, and the other realistic pass-through: no Orchard
    // bundle, and a coinbase input spends no prevout, so neither arm fires.
    // Nothing here depends on the version being pre-V6.
    let bytes = hex::decode(V4_COINBASE_HEX).expect("fixture is valid hex");
    let evidence = classify_with_evidence(&bytes);
    println!("{evidence:?}");

    assert_eq!(evidence.class, Class::PassThrough);
    assert_eq!(evidence.version, "V4");
    assert!(
        !evidence.transparent_only,
        "a coinbase input is not a spend"
    );
    assert_eq!(evidence.orchard_actions, 0);
    assert_eq!(evidence.orchard_vb, 0);
    assert_eq!(evidence.ironwood_vb, 0);
    assert_eq!(evidence.inputs, 1);
    assert_eq!(evidence.outputs, 4);
}

#[test]
fn empty_body_is_unparseable() {
    let evidence = classify_with_evidence(&[]);
    assert_eq!(evidence.class, Class::Unparseable);
    assert_eq!(evidence.version, "unparseable");
    assert!(evidence.error.is_some());
    // Fail-safe for privacy: the caller must route this like a migration.
    assert!(evidence.class.treat_as_migration());
}

#[test]
fn garbage_is_unparseable() {
    assert_eq!(classify(&[0xde, 0xad, 0xbe, 0xef]), Class::Unparseable);
    assert_eq!(classify(&[0x00; 128]), Class::Unparseable);
    assert_eq!(classify(&[0xff; 128]), Class::Unparseable);
}

#[test]
fn truncated_migration_is_unparseable_not_pass_through() {
    // The dangerous failure would be classifying a damaged migration as an
    // ordinary transaction. It must land in the fail-safe bucket instead.
    let truncated = &V6_MIGRATION[..V6_MIGRATION.len() / 2];
    assert_eq!(classify(truncated), Class::Unparseable);
    assert!(classify(truncated).treat_as_migration());
}

#[test]
fn trailing_bytes_are_unparseable() {
    // zebra's deserializer stops at the end of the transaction and ignores the
    // rest, so without the full-consumption check this parses Ok and the shim
    // would classify a prefix of what the backing node actually receives.
    let mut trailing = V6_MIGRATION.to_vec();
    trailing.extend_from_slice(&[0xff; 16]);

    let evidence = classify_with_evidence(&trailing);
    assert_eq!(evidence.class, Class::Unparseable);
    assert!(evidence
        .error
        .as_deref()
        .is_some_and(|err| err.contains("trailing bytes")));
    // A shim with a hub diverts these rather than refusing them as junk.
    assert!(evidence.has_trailing_bytes());
    assert!(!classify_with_evidence(&[0xff; 64]).has_trailing_bytes());
    assert!(!classify_with_evidence(&V6_MIGRATION[..V6_MIGRATION.len() / 2]).has_trailing_bytes());
}

#[test]
fn a_trailing_byte_gets_no_txid() {
    let padded = [MAINNET_NU7_MIGRATION, &[0x00]].concat();
    assert_eq!(zero_indexer_shim::nym::local_txid(&padded), "");
}

#[test]
fn single_byte_truncations_never_pass_through() {
    // Every prefix of a real migration is either a parse failure or a
    // trailing/short read. None of them may be classified as an ordinary
    // transaction, since each one is a damaged migration.
    for len in [1, 8, 64, 512, 4096, V6_MIGRATION.len() - 1] {
        assert_eq!(
            classify(&V6_MIGRATION[..len]),
            Class::Unparseable,
            "prefix of {len} bytes must not pass through"
        );
    }
}

#[test]
fn classify_matches_classify_with_evidence_everywhere() {
    for bytes in [
        V6_MIGRATION,
        V6_REVERSE,
        V6_ORCHARD_ONLY,
        V6_ORCHARD_ZERO,
        V6_IRONWOOD_ONLY,
        V6_TRANSPARENT_ONLY,
        V6_SAPLING_TO_IRONWOOD,
        V5_SAPLING_DESHIELD,
        &[][..],
        &[0xff; 32][..],
    ] {
        assert_eq!(classify(bytes), classify_with_evidence(bytes).class);
    }
}
