use super::*;
use proptest::prelude::*;

fn scopes(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn key_ranges_compose_with_admin_ranges() {
    let read = scopes(&["subscriptions.read"]);
    let empty: Vec<String> = Vec::new();

    // admin all + key all -> all
    let (permissions, own_permissions) =
        combine_key_permissions(&read, &empty, Some(&read), &empty, false);
    assert_eq!(permissions, read);
    assert!(own_permissions.is_empty());

    // admin all + key own -> own
    let (permissions, own_permissions) =
        combine_key_permissions(&read, &empty, Some(&empty), &read, false);
    assert!(permissions.is_empty());
    assert_eq!(own_permissions, read);

    // admin own + key all -> own
    let (permissions, own_permissions) =
        combine_key_permissions(&empty, &read, Some(&read), &empty, false);
    assert!(permissions.is_empty());
    assert_eq!(own_permissions, read);

    // admin own + key own -> own
    let (permissions, own_permissions) =
        combine_key_permissions(&empty, &read, Some(&empty), &read, false);
    assert!(permissions.is_empty());
    assert_eq!(own_permissions, read);

    // The admin revokes a scope; the key loses it even though the key still
    // requests it.
    let (permissions, own_permissions) =
        combine_key_permissions(&empty, &empty, Some(&read), &read, false);
    assert!(permissions.is_empty());
    assert!(own_permissions.is_empty());

    // Inherited keys follow the admin.
    let (permissions, own_permissions) = combine_key_permissions(&read, &read, None, &empty, true);
    assert_eq!(permissions, read);
    assert_eq!(own_permissions, read);

    // Key own ranges cannot widen key all ranges.
    let (permissions, own_permissions) =
        combine_key_permissions(&read, &read, Some(&read), &read, false);
    assert_eq!(permissions, read);
    assert!(own_permissions.is_empty());
}

proptest! {
    #[test]
    fn key_scopes_never_exceed_admin_ranges(
        admin_all_indices in prop::collection::vec(0usize..4, 0..5),
        admin_own_indices in prop::collection::vec(0usize..4, 0..5),
        key_all_indices in prop::collection::vec(0usize..4, 0..5),
        key_own_indices in prop::collection::vec(0usize..4, 0..5),
    ) {
        const AVAILABLE: &[&str] = &[
            "subscriptions.read",
            "subscriptions.write",
            "nodes.read",
            "api_keys.read",
        ];
        let map = |indices: Vec<usize>| {
            indices
                .into_iter()
                .filter_map(|index| AVAILABLE.get(index).copied())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let admin_all = map(admin_all_indices);
        let admin_own = map(admin_own_indices);
        let key_all = map(key_all_indices);
        let key_own = map(key_own_indices);
        let admin_union = admin_all
            .iter()
            .chain(admin_own.iter())
            .collect::<std::collections::BTreeSet<_>>();
        let key_union = key_all
            .iter()
            .chain(key_own.iter())
            .collect::<std::collections::BTreeSet<_>>();

        let (permissions, own_permissions) =
            combine_key_permissions(&admin_all, &admin_own, Some(&key_all), &key_own, false);

        for scope in &permissions {
            prop_assert!(admin_all.contains(scope));
            prop_assert!(key_all.contains(scope));
        }
        for scope in &own_permissions {
            prop_assert!(admin_union.contains(scope));
            prop_assert!(key_union.contains(scope));
            prop_assert!(!permissions.contains(scope));
        }
    }
}
