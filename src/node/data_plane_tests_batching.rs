use crate::control::ThrottleSink;
use tempfile::tempdir;

use super::read_last_good;
use super::tests::openvpn_projection;

#[test]
fn assignment_replay_defers_projection_writes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state/desired-state.json");
    let mut projection = openvpn_projection(dir.path(), crate::id::Id::from(7u128));
    projection.begin_assignments();
    projection.assigned(1);
    projection.apply(1, 0, false);
    assert!(!path.exists());
    projection.end_assignments();
    let state = read_last_good(&path).unwrap().unwrap();
    assert_eq!(state.assignments.len(), 1);
    assert_eq!(state.assignments[0].subscription_id, 1);
}
