use super::*;

pub fn manifest(principal: &Principal, now: u64) -> Manifest {
    let actions: Vec<_> = specs()
        .into_iter()
        .filter(|spec| spec.can(principal))
        .collect();
    let mut navigation = vec![
        NavItem {
            id: "overview".into(),
            label: "Overview".into(),
            icon: "dashboard".into(),
            order: 0,
            actions: Vec::new(),
        },
        NavItem {
            id: "subscriptions".into(),
            label: "Users".into(),
            icon: "users".into(),
            order: 10,
            actions: Vec::new(),
        },
        NavItem {
            id: "subscription".into(),
            label: "Subscription".into(),
            icon: "book".into(),
            order: 15,
            actions: Vec::new(),
        },
        NavItem {
            id: "vouchers".into(),
            label: "Vouchers".into(),
            icon: "ticket".into(),
            order: 20,
            actions: Vec::new(),
        },
        NavItem {
            id: "access_groups".into(),
            label: "Access groups".into(),
            icon: "globe".into(),
            order: 24,
            actions: Vec::new(),
        },
        NavItem {
            id: "provisioning_templates".into(),
            label: "Provisioning templates".into(),
            icon: "template".into(),
            order: 25,
            actions: Vec::new(),
        },
        NavItem {
            id: "fleet".into(),
            label: "Fleet".into(),
            icon: "activity".into(),
            order: 28,
            actions: Vec::new(),
        },
        NavItem {
            id: "nodes".into(),
            label: "Nodes".into(),
            icon: "server".into(),
            order: 30,
            actions: Vec::new(),
        },
        NavItem {
            id: "inbounds".into(),
            label: "Inbounds".into(),
            icon: "globe".into(),
            order: 31,
            actions: Vec::new(),
        },
        NavItem {
            id: "outbounds".into(),
            label: "Outbounds".into(),
            icon: "link".into(),
            order: 32,
            actions: Vec::new(),
        },
        NavItem {
            id: "routing".into(),
            label: "Routing".into(),
            icon: "route".into(),
            order: 33,
            actions: Vec::new(),
        },
        NavItem {
            id: "api_keys".into(),
            label: "API keys".into(),
            icon: "key".into(),
            order: 89,
            actions: Vec::new(),
        },
        NavItem {
            id: "panel".into(),
            label: "Admins".into(),
            icon: "settings".into(),
            order: 90,
            actions: Vec::new(),
        },
        NavItem {
            id: "logs".into(),
            label: "Logs".into(),
            icon: "receipt".into(),
            order: 38,
            actions: Vec::new(),
        },
    ];
    for item in &mut navigation {
        item.actions = actions
            .iter()
            .filter(|action| action.category == item.id)
            .map(|action| action.id.clone())
            .collect();
    }
    navigation.retain(|item| !item.actions.is_empty() || item.id == "fleet");

    Manifest {
        version: MANIFEST_VERSION,
        generated_at: now,
        principal: principal.clone(),
        navigation,
        actions,
    }
}
