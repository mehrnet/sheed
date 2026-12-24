use super::*;

fn policy() -> ThrottlePolicy {
    ThrottlePolicy::new(
        1000,
        vec![
            ThrottleTier {
                remaining_at_most_bytes: 10,
                rate_bps: 10,
            },
            ThrottleTier {
                remaining_at_most_bytes: 100,
                rate_bps: 100,
            },
        ],
    )
    .unwrap()
}

#[test]
fn tiers_are_monotonic_and_boundary_inclusive() {
    let p = policy();
    assert_eq!(p.rate_for(0), 0);
    assert_eq!(p.rate_for(1), 10);
    assert_eq!(p.rate_for(10), 10);
    assert_eq!(p.rate_for(11), 100);
    assert_eq!(p.rate_for(100), 100);
    assert_eq!(p.rate_for(101), 1000);
}

#[test]
fn policy_rejects_zero_and_duplicate_thresholds() {
    assert!(
        ThrottlePolicy::new(
            1,
            vec![ThrottleTier {
                remaining_at_most_bytes: 0,
                rate_bps: 1
            }]
        )
        .is_err()
    );
    assert!(
        ThrottlePolicy::new(
            1,
            vec![
                ThrottleTier {
                    remaining_at_most_bytes: 5,
                    rate_bps: 1
                },
                ThrottleTier {
                    remaining_at_most_bytes: 5,
                    rate_bps: 2
                },
            ]
        )
        .is_err()
    );
}

#[test]
fn policy_rejects_non_monotonic_rates() {
    // More remaining must not be slower.
    assert!(
        ThrottlePolicy::new(
            1_000,
            vec![
                ThrottleTier {
                    remaining_at_most_bytes: 10,
                    rate_bps: 100
                },
                ThrottleTier {
                    remaining_at_most_bytes: 100,
                    rate_bps: 10
                },
            ]
        )
        .is_err()
    );
    // The full-rate regime sits above the last tier, so it must be at
    // least as fast as that tier.
    assert!(
        ThrottlePolicy::new(
            100,
            vec![ThrottleTier {
                remaining_at_most_bytes: 10,
                rate_bps: 200
            }]
        )
        .is_err()
    );
    assert!(
        ThrottlePolicy::new(
            100,
            vec![ThrottleTier {
                remaining_at_most_bytes: 10,
                rate_bps: 0
            }]
        )
        .is_ok()
    );
}
