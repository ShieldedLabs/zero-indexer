//! The fragment reconstructor that the Nym SDK receives with.
//!
//! `shim/Cargo.toml` patches `nym-sphinx-chunking` to the copy in `vendor/`.
//! That copy accepts one unlinked set of at most 64 fragments for each message.
//! The largest frame a hub sends to the shim is `wire::FRAME_BYTES`, and these
//! tests hold both ends of that rule: such a frame comes through, and a message
//! that continues from a previous set is dropped. The crate's own tests take
//! each rule alone.

use nym_sphinx_chunking::reconstruction::MessageReconstructor;
use nym_sphinx_chunking::split_into_sets;
use rand::rngs::OsRng;
use zero_indexer_wire::FRAME_BYTES;

/// Below the 1611 bytes of plaintext that a regular sphinx packet gives a reply
/// at the pinned nym tag, so the fragment counts here are upper bounds. A frame
/// fits in 64 fragments for any value above about 1031. Check the figure again
/// on each nym bump.
const PLAINTEXT_PER_PACKET: usize = 1500;

/// Feed every fragment of `message` and return the last reconstruction.
fn receive(reconstructor: &mut MessageReconstructor, message: &[u8]) -> Option<Vec<u8>> {
    let mut out = None;
    for fragment in split_into_sets(&mut OsRng, message, PLAINTEXT_PER_PACKET)
        .into_iter()
        .flatten()
    {
        let fragment = reconstructor
            .recover_fragment(fragment.into_bytes())
            .expect("a fragment the splitter made parses");
        let linked = fragment.previous_fragments_set_id().is_some();
        let got = reconstructor.insert_new_fragment(fragment);
        assert!(
            !(linked && got.is_some()),
            "a fragment with a previous-set link completed a message"
        );
        out = got.map(|(bytes, _)| bytes).or(out);
    }
    out
}

#[test]
fn a_full_frame_is_one_unlinked_set_and_comes_through() {
    // Three bytes more than a frame: the SDK adds a type, a tag and a padding marker.
    let message = vec![0x5a; FRAME_BYTES + 3];
    let sets = split_into_sets(&mut OsRng, &message, PLAINTEXT_PER_PACKET);
    assert_eq!(sets.len(), 1);
    assert!(sets[0].len() <= 64, "{} fragments", sets[0].len());

    let mut reconstructor = MessageReconstructor::new();
    assert_eq!(receive(&mut reconstructor, &message), Some(message));
}

#[test]
fn a_fragment_with_a_previous_set_link_is_dropped() {
    // Larger than one set of 255 fragments, so the splitter links a second set.
    let message = vec![0x5a; 400_000];
    let sets = split_into_sets(&mut OsRng, &message, PLAINTEXT_PER_PACKET);
    assert_eq!(sets.len(), 2);
    assert!(sets[1][0].previous_fragments_set_id().is_some());

    let mut reconstructor = MessageReconstructor::new();
    assert_eq!(receive(&mut reconstructor, &message), None);

    // The reconstructor still serves a frame afterwards.
    let frame = vec![0xa5; FRAME_BYTES];
    assert_eq!(receive(&mut reconstructor, &frame), Some(frame));
}
