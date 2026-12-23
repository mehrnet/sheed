use super::tests_support::*;
use super::*;

#[test]
fn reports_are_suppressed_until_the_assignment_is_confirmed() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    assert_eq!(session.assignment_count(), 1);

    session.begin_session(EPOCH + 1, 0);
    session
        .on_message(welcome(EPOCH + 1), 0, &mut meter, &mut sink)
        .unwrap();
    meter.add(SUB, 100);

    // Unconfirmed: usage is sampled but not reported.
    let out = session.on_tick(1_000, &mut meter, &mut sink);
    assert!(out.is_empty());
    assert_eq!(session.estimated_remaining(SUB), Some(900));

    // Re-assign, snapshot, and complete the sync; the accumulated usage is
    // then reportable.
    session
        .on_message(assign(SUB), 1_000, &mut meter, &mut sink)
        .unwrap();
    session
        .on_message(
            snapshot(SUB, EPOCH + 1, 2, 900, 0, true),
            1_000,
            &mut meter,
            &mut sink,
        )
        .unwrap();
    session
        .on_message(Message::AssignmentsComplete, 1_000, &mut meter, &mut sink)
        .unwrap();
    let out = session.on_tick(2_000, &mut meter, &mut sink);
    assert!(matches!(out[0], Message::Report(ref report) if report.entries[0].bytes == 100));
}

#[test]
fn duplicate_welcome_does_not_invalidate_assignments() {
    let mut session = test_session();
    let mut meter = FakeMeter::default();
    let mut sink = FakeSink::default();
    register(&mut session, &mut meter, &mut sink);
    let before = session.assignment_count();

    session
        .on_message(welcome(EPOCH), 0, &mut meter, &mut sink)
        .unwrap();
    assert_eq!(session.assignment_count(), before);
    assert!(session.registered());
}
