use super::*;

pub async fn execute(
    state: &ApiState,
    principal: &Principal,
    spec: &ActionSpec,
    input: &Map<String, Value>,
    request_id: Option<&str>,
    idempotency_key: Option<&str>,
    now: u64,
) -> Result<Value, ActionError> {
    let action_id = spec.id.as_str();
    crate::panel::policy::authorize(state, principal, spec, input).await?;
    match action_id {
        "server.status" => server_status(state, now).await,
        "panel.update.check" => updates::check_panel_update(state, now).await,
        "panel.update.set_mirror" => updates::set_update_mirror(state, input, now).await,
        "panel.update.start" => {
            updates::start_panel_update(state, principal, request_id, now).await
        }
        "jobs.list" => list_jobs(state, input).await,
        "jobs.get" => get_job(state, input).await,
        "jobs.replay" => replay_job(state, principal, input, now).await,
        "journal.list" => list_journal(state, input).await,
        "journal.export" => export_journal(state, input).await,
        "journal.archive" => archive_journal(state, input).await,
        "journal.verify" => verify_journal(state, input).await,
        "journal.checkpoint" => create_checkpoint(state, now).await,
        "journal.checkpoints" => list_checkpoints(state, input).await,
        "journal.prune" => prune_journal(state, input, now).await,
        "system.backup" => backup_database(state, input, now).await,
        "alerts.list" => list_alerts(state, input).await,
        "alerts.ack" => acknowledge_alert(state, principal, input, now).await,
        "notifications.list" => list_notifications(state, principal, input).await,
        "notifications.read" => read_notification(state, principal, input, now).await,
        "notifications.ack" => acknowledge_notification(state, principal, input, now).await,
        "notifications.read_all" => read_all_notifications(state, principal, now).await,
        "notifications.hooks" => list_notification_hooks(state, input).await,
        "notifications.hook.create" => create_notification_hook(state, input, now).await,
        "notifications.hook.delete" => delete_notification_hook(state, input).await,
        "notifications.send" => send_notification(state, input, now).await,
        "journal.get" => get_journal_entry(state, input).await,
        "subscriptions.list" => list_subscriptions(state, principal, input).await,
        "subscriptions.get" => get_subscription(state, input, now).await,
        "subscriptions.channels" => list_channels(state, principal, input).await,
        "subscriptions.access" => get_subscription_access(state, input).await,
        "subscriptions.set_access_group" => set_access_group(state, input, now).await,
        "subscriptions.set_route" => set_subscription_route(state, input, now).await,
        "subscriptions.clear_route" => clear_subscription_route(state, input, now).await,
        "subscriptions.create" => create(state, principal, input, now).await,
        "subscriptions.create_empty" => create_empty(state, principal, input, now).await,
        "subscriptions.activate_quota" => activate(state, input, now, data_quota(input)?).await,
        "subscriptions.update_quota" => update_quota(state, input, now).await,
        "subscriptions.set_billing_mode" => set_billing_mode(state, input, now).await,
        "subscriptions.batch_activate_quota" => {
            batch_activate(state, input, now, data_quota(input)?).await
        }
        "subscriptions.batch_assign" => batch_assign(state, input).await,
        "subscriptions.batch_unassign" => batch_unassign(state, input).await,
        "subscriptions.batch_create" => batch::create(state, principal, input, now).await,
        "subscriptions.batch_delete" => batch::delete(state, input, now).await,
        "subscriptions.batch_apply_template" => batch::apply_template(state, input, now).await,
        "subscriptions.burn_quota" => burn_quota(state, input, now).await,
        "subscriptions.void_quota" => void_quota(state, input, now).await,
        "subscriptions.assign" => assign(state, input).await,
        "subscriptions.unassign" => unassign(state, input).await,
        "subscriptions.set_user" => set_subscription_user(state, input).await,
        "subscriptions.apply_template" => apply_template(state, input, now).await,
        "subscriptions.rotate_token" => rotate_token(state, input, now).await,
        "subscriptions.set_assignments" => {
            set_assignments(state, principal, input, request_id, now).await
        }
        "vouchers.products.list" => list_voucher_products(state).await,
        "vouchers.redemptions.list" => list_redemptions(state, principal, input).await,
        "vouchers.products.set" => set_voucher_product(state, input, now).await,
        "vouchers.products.delete" => delete_voucher_product(state, input).await,
        "vouchers.redeem" => redeem(state, principal, input, idempotency_key, now).await,
        "nodes.list" => list_nodes(state).await,
        "nodes.provision" => provision_node(state, input, now).await,
        "nodes.enroll" => enroll_node(state, input, now).await,
        "nodes.sync" => sync_node(state, principal, input, request_id, now).await,
        "nodes.update" => {
            updates::start_node_update(state, principal, input, request_id, now).await
        }
        "nodes.set_address" => set_node_address(state, input).await,
        "nodes.set_location" => set_node_location(state, input).await,
        "nodes.revoke" => revoke_node(state, input).await,
        "nodes.drain" => drain(state, input, now).await,
        "outbounds.list" => list_outbounds(state).await,
        "outbounds.get" => get_outbound(state, input).await,
        "outbounds.import" => import_outbound(state, input, now).await,
        "outbounds.assign" => assign_outbound(state, input, now).await,
        "outbounds.set_enabled" => set_outbound_enabled(state, input, now).await,
        "outbounds.delete" => delete_outbound(state, input).await,
        "access_groups.list" => list_access_groups(state).await,
        "access_groups.get" => get_access_group(state, input).await,
        "access_groups.import" => import_access_group(state, input, now).await,
        "access_groups.set_access" => set_access_group_access(state, input, now).await,
        "access_groups.delete" => delete_access_group(state, input).await,
        "provisioning_templates.list" => list_provisioning_templates(state).await,
        "provisioning_templates.get" => get_provisioning_template(state, input).await,
        "provisioning_templates.import" => import_provisioning_template(state, input, now).await,
        "provisioning_templates.delete" => delete_provisioning_template(state, input).await,
        "inbounds.list" => list_inbounds(state).await,
        "inbounds.get" => get_inbound(state, input).await,
        "inbounds.import" => import_inbound(state, input, now).await,
        "inbounds.assign" => assign_inbound(state, input, now).await,
        "inbounds.set_enabled" => set_inbound_enabled(state, input, now).await,
        "inbounds.delete" => delete_inbound(state, input).await,
        "routing.graph" => routing_graph(state, now).await,
        "api_keys.list" => api_keys::list(state, principal, input).await,
        "api_keys.create" => api_keys::create(state, principal, input, now).await,
        "api_keys.update" => api_keys::update(state, principal, input, now).await,
        "api_keys.delete" => api_keys::delete(state, principal, input).await,
        "account.mfa.enroll" => mfa::enroll(state, principal, input, now).await,
        "account.mfa.enable" => mfa::enable(state, principal, input, now).await,
        "account.mfa.disable" => mfa::disable(state, principal, input, now).await,
        "account.password.change" => change_password(state, principal, input, now).await,
        "account.settings.get" => account_settings(state, principal).await,
        "panel.admins.list" => panel::list_admins(state, principal).await,
        "panel.admins.create" => panel::create_admin(state, principal, input, now).await,
        "panel.admins.update" => panel::update_admin(state, principal, input).await,
        "panel.admins.password.reset" => panel::reset_password(state, principal, input, now).await,
        "panel.admins.delete" => panel::delete_admin(state, principal, input).await,
        "subscription.settings.get" => subscription_pages::settings_get(state).await,
        "subscription.settings.update" => {
            subscription_pages::settings_update(state, input, now).await
        }
        "subscription.templates.create" => {
            subscription_pages::create_template(state, input, now).await
        }
        "subscription.templates.update" => {
            subscription_pages::update_template(state, input, now).await
        }
        "subscription.templates.delete" => subscription_pages::delete_template(state, input).await,
        "subscription.overrides.get" => subscription_pages::get_override(state, input).await,
        "subscription.overrides.update" => {
            subscription_pages::update_override(state, input, now).await
        }
        "subscription.overrides.delete" => subscription_pages::delete_override(state, input).await,
        "subscription.templates.preview" => {
            subscription_pages::preview_template(state, input).await
        }
        _ => Err(ActionError::not_found(format!(
            "unknown action `{action_id}`"
        ))),
    }
}
