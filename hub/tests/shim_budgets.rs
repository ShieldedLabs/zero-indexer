//! The shim passes through a Sapling transaction that its hub lane cannot hold.
//! Its copy of the lane budgets must equal the hub's.

use zero_indexer_hub::queue::{FLUSH_BUDGET, UNVERIFIED_FLUSH_BUDGET};

fn shim_const(source: &str, name: &str) -> u32 {
    let prefix = format!("pub const {name}: u32 = ");
    let line = source
        .lines()
        .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("{name} is in shim/src/classify.rs"));
    line.trim_end_matches(';').parse().expect("a u32 literal")
}

#[test]
fn the_shim_lane_budgets_match_the_hub() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../shim/src/classify.rs");
    let source = std::fs::read_to_string(path).expect("the shim source is in the checkout");
    assert_eq!(
        shim_const(&source, "PROVEN_LANE_BUDGET"),
        FLUSH_BUDGET - UNVERIFIED_FLUSH_BUDGET
    );
    assert_eq!(
        shim_const(&source, "UNVERIFIED_LANE_BUDGET"),
        UNVERIFIED_FLUSH_BUDGET
    );
}
