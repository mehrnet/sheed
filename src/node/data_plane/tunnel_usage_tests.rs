use super::usage::accumulate_tunnel_usage;
use std::collections::BTreeMap;

#[test]
fn first_observation_only_seeds_the_baseline() {
    let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
    accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), true);
    assert!(totals.is_empty());
    assert_eq!(last[&1], 500);
}

#[test]
fn later_observations_add_only_the_delta() {
    let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
    accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), true);
    accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 900)]), true);
    assert_eq!(totals[&1], 400);
}

#[test]
fn counter_resets_are_treated_as_new_usage() {
    let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
    accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), true);
    accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 100)]), true);
    assert_eq!(totals[&1], 100);
}

#[test]
fn unseeded_first_observation_counts_from_zero() {
    let (mut totals, mut last) = (BTreeMap::new(), BTreeMap::new());
    accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 500)]), false);
    assert_eq!(totals[&1], 500);
    accumulate_tunnel_usage(&mut totals, &mut last, BTreeMap::from([(1, 900)]), false);
    assert_eq!(totals[&1], 900);
}
