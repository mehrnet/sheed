# Surface parity

Generated from the API action catalog and the curated CLI, TUI, and WebUI surface
catalogs. Catalogs live in `src/panel/surface/cli.json`,
`src/panel/surface/tui.json`, and `web/src/surface.json`. Each surface has its own
hand-authored catalog; API actions are never used to generate UI or navigation at
runtime. Gaps are tracked in `docs/surface-gaps.json` and enforced by
`tests/surface_parity.rs`. Remaining gaps are implemented manually, one surface
family at a time.

Refresh after changing catalogs or baselining new API additions:

```bash
SHEED_UPDATE_SURFACE_PARITY=1 cargo test --test surface_parity
```

## Summary

| Surface | Actions covered | Actions missing | Fields covered | Fields missing |
|---|---:|---:|---:|---:|
| CLI | 1 / 109 | 108 | 0 / 272 | 272 |
| TUI | 0 / 109 | 109 | 0 / 272 | 272 |
| WEB | 103 / 109 | 6 | 0 / 272 | 272 |

## CLI

### Missing actions

- **access_groups**: `access_groups.delete`, `access_groups.get`, `access_groups.import`, `access_groups.list`, `access_groups.set_access`
- **account**: `account.mfa.disable`, `account.mfa.enable`, `account.mfa.enroll`, `account.password.change`, `account.settings.get`
- **api_keys**: `api_keys.create`, `api_keys.delete`, `api_keys.list`, `api_keys.update`
- **inbounds**: `inbounds.assign`, `inbounds.delete`, `inbounds.get`, `inbounds.import`, `inbounds.list`, `inbounds.set_enabled`
- **logs**: `alerts.ack`, `alerts.list`, `jobs.get`, `jobs.list`, `jobs.replay`, `journal.archive`, `journal.checkpoint`, `journal.checkpoints`, `journal.export`, `journal.get`, `journal.list`, `journal.prune`, `journal.verify`, `system.backup`
- **nodes**: `nodes.drain`, `nodes.enroll`, `nodes.list`, `nodes.provision`, `nodes.revoke`, `nodes.set_address`, `nodes.set_location`, `nodes.sync`, `nodes.update`
- **outbounds**: `outbounds.assign`, `outbounds.delete`, `outbounds.get`, `outbounds.import`, `outbounds.list`, `outbounds.set_enabled`
- **overview**: `notifications.ack`, `notifications.hook.create`, `notifications.hook.delete`, `notifications.hooks`, `notifications.list`, `notifications.read`, `notifications.read_all`, `notifications.send`, `panel.update.check`, `panel.update.set_mirror`, `panel.update.start`
- **panel**: `panel.admins.create`, `panel.admins.delete`, `panel.admins.list`, `panel.admins.password.reset`, `panel.admins.update`
- **provisioning_templates**: `provisioning_templates.delete`, `provisioning_templates.get`, `provisioning_templates.import`, `provisioning_templates.list`
- **routing**: `routing.graph`
- **subscription**: `subscription.overrides.delete`, `subscription.overrides.get`, `subscription.overrides.update`, `subscription.settings.get`, `subscription.settings.update`, `subscription.templates.create`, `subscription.templates.delete`, `subscription.templates.preview`, `subscription.templates.update`
- **subscriptions**: `subscriptions.access`, `subscriptions.activate_quota`, `subscriptions.apply_template`, `subscriptions.assign`, `subscriptions.batch_activate_quota`, `subscriptions.batch_apply_template`, `subscriptions.batch_assign`, `subscriptions.batch_create`, `subscriptions.batch_delete`, `subscriptions.batch_unassign`, `subscriptions.burn_quota`, `subscriptions.channels`, `subscriptions.clear_route`, `subscriptions.create`, `subscriptions.create_empty`, `subscriptions.get`, `subscriptions.list`, `subscriptions.rotate_token`, `subscriptions.set_access_group`, `subscriptions.set_assignments`, `subscriptions.set_route`, `subscriptions.set_user`, `subscriptions.unassign`, `subscriptions.void_quota`
- **vouchers**: `vouchers.products.delete`, `vouchers.products.list`, `vouchers.products.set`, `vouchers.redeem`, `vouchers.redemptions.list`

### Missing fields on covered actions

None.

## TUI

### Missing actions

- **access_groups**: `access_groups.delete`, `access_groups.get`, `access_groups.import`, `access_groups.list`, `access_groups.set_access`
- **account**: `account.mfa.disable`, `account.mfa.enable`, `account.mfa.enroll`, `account.password.change`, `account.settings.get`
- **api_keys**: `api_keys.create`, `api_keys.delete`, `api_keys.list`, `api_keys.update`
- **inbounds**: `inbounds.assign`, `inbounds.delete`, `inbounds.get`, `inbounds.import`, `inbounds.list`, `inbounds.set_enabled`
- **logs**: `alerts.ack`, `alerts.list`, `jobs.get`, `jobs.list`, `jobs.replay`, `journal.archive`, `journal.checkpoint`, `journal.checkpoints`, `journal.export`, `journal.get`, `journal.list`, `journal.prune`, `journal.verify`, `system.backup`
- **nodes**: `nodes.drain`, `nodes.enroll`, `nodes.list`, `nodes.provision`, `nodes.revoke`, `nodes.set_address`, `nodes.set_location`, `nodes.sync`, `nodes.update`
- **outbounds**: `outbounds.assign`, `outbounds.delete`, `outbounds.get`, `outbounds.import`, `outbounds.list`, `outbounds.set_enabled`
- **overview**: `notifications.ack`, `notifications.hook.create`, `notifications.hook.delete`, `notifications.hooks`, `notifications.list`, `notifications.read`, `notifications.read_all`, `notifications.send`, `panel.update.check`, `panel.update.set_mirror`, `panel.update.start`, `server.status`
- **panel**: `panel.admins.create`, `panel.admins.delete`, `panel.admins.list`, `panel.admins.password.reset`, `panel.admins.update`
- **provisioning_templates**: `provisioning_templates.delete`, `provisioning_templates.get`, `provisioning_templates.import`, `provisioning_templates.list`
- **routing**: `routing.graph`
- **subscription**: `subscription.overrides.delete`, `subscription.overrides.get`, `subscription.overrides.update`, `subscription.settings.get`, `subscription.settings.update`, `subscription.templates.create`, `subscription.templates.delete`, `subscription.templates.preview`, `subscription.templates.update`
- **subscriptions**: `subscriptions.access`, `subscriptions.activate_quota`, `subscriptions.apply_template`, `subscriptions.assign`, `subscriptions.batch_activate_quota`, `subscriptions.batch_apply_template`, `subscriptions.batch_assign`, `subscriptions.batch_create`, `subscriptions.batch_delete`, `subscriptions.batch_unassign`, `subscriptions.burn_quota`, `subscriptions.channels`, `subscriptions.clear_route`, `subscriptions.create`, `subscriptions.create_empty`, `subscriptions.get`, `subscriptions.list`, `subscriptions.rotate_token`, `subscriptions.set_access_group`, `subscriptions.set_assignments`, `subscriptions.set_route`, `subscriptions.set_user`, `subscriptions.unassign`, `subscriptions.void_quota`
- **vouchers**: `vouchers.products.delete`, `vouchers.products.list`, `vouchers.products.set`, `vouchers.redeem`, `vouchers.redemptions.list`

### Missing fields on covered actions

None.

## WEB

### Missing actions

- **panel**: `panel.admins.create`, `panel.admins.delete`, `panel.admins.list`, `panel.admins.password.reset`, `panel.admins.update`
- **subscriptions**: `subscriptions.void_quota`

### Missing fields on covered actions

- `access_groups.delete`: `access_group_id`
- `access_groups.get`: `access_group_id`
- `access_groups.import`: `access_group_id`, `description`, `enabled`, `inbound_ids`, `name`, `outbound_ids`
- `access_groups.set_access`: `access_group_id`, `inbound_ids`, `outbound_ids`
- `account.mfa.disable`: `code`
- `account.mfa.enable`: `code`
- `account.password.change`: `current_password`, `new_password`
- `alerts.ack`: `rule`
- `alerts.list`: `limit`
- `api_keys.create`: `admin_id`, `description`, `expires_in_days`, `inherit_permissions`, `name`, `own_permissions`, `permissions`
- `api_keys.delete`: `key_id`
- `api_keys.list`: `admin_id`, `include_revoked`
- `api_keys.update`: `description`, `expires_in_days`, `key_id`, `name`, `own_permissions`, `permissions`, `permissions_mode`, `revoked`
- `inbounds.assign`: `inbound_id`, `node_ids`
- `inbounds.delete`: `inbound_id`
- `inbounds.get`: `inbound_id`
- `inbounds.import`: `enabled`, `inbound_id`, `name`, `node_ids`, `protocol`, `settings`, `users`
- `inbounds.set_enabled`: `enabled`, `inbound_id`
- `jobs.get`: `job_id`
- `jobs.list`: `cursor`, `limit`, `status`
- `jobs.replay`: `job_id`
- `journal.archive`: `actor`, `actor_ip`, `context`, `cursor`, `full_text`, `level`, `levels`, `limit`, `query`, `request_id`, `since`, `sort`, `source`, `source_id`, `sources`, `until`
- `journal.checkpoints`: `limit`
- `journal.export`: `actor`, `actor_ip`, `context`, `format`, `full_text`, `ids`, `level`, `levels`, `limit`, `query`, `request_id`, `scope`, `since`, `sort`, `source`, `source_id`, `sources`, `until`
- `journal.get`: `id`
- `journal.list`: `actor`, `actor_ip`, `context`, `cursor`, `full_text`, `level`, `levels`, `limit`, `query`, `request_id`, `since`, `sort`, `source`, `source_id`, `sources`, `until`
- `journal.prune`: `max_rows`, `retention_days`
- `journal.verify`: `after_hash`, `cursor`, `include_archive`, `limit`
- `nodes.drain`: `deadline_seconds`, `reason`
- `nodes.enroll`: `address`, `dns_names`, `name`
- `nodes.provision`: `cert_fingerprint`, `node_id`, `token`
- `nodes.revoke`: `node_id`, `revoked`
- `nodes.set_address`: `address`, `node_id`
- `nodes.set_location`: `country`, `country_name`, `display_name`, `node_id`
- `nodes.sync`: `node_id`
- `nodes.update`: `node_id`
- `notifications.ack`: `notification_id`
- `notifications.hook.create`: `kind`, `scope`, `secret`, `url`
- `notifications.hook.delete`: `hook_id`
- `notifications.hooks`: `limit`
- `notifications.list`: `cursor`, `kind`, `limit`, `scope`, `severity`, `unread`
- `notifications.read`: `notification_id`
- `notifications.send`: `body`, `context`, `kind`, `scope`, `severity`, `subscription_id`, `title`
- `outbounds.assign`: `node_ids`, `outbound_id`
- `outbounds.delete`: `outbound_id`
- `outbounds.get`: `outbound_id`
- `outbounds.import`: `enabled`, `name`, `node_ids`, `outbound_id`, `protocol`, `settings`
- `outbounds.set_enabled`: `enabled`, `outbound_id`
- `panel.update.set_mirror`: `mirror_url`
- `provisioning_templates.delete`: `template_id`
- `provisioning_templates.get`: `template_id`
- `provisioning_templates.import`: `access_group_id`, `burnable`, `description`, `duration_h`, `enabled`, `name`, `quota_gb`, `template_id`
- `subscription.overrides.delete`: `user_id`
- `subscription.overrides.get`: `user_id`
- `subscription.overrides.update`: `settings`, `template_id`, `user_id`
- `subscription.settings.update`: `default_template_id`, `settings`
- `subscription.templates.create`: `content`, `description`, `enabled`, `name`
- `subscription.templates.delete`: `template_id`
- `subscription.templates.preview`: `content`, `settings`, `template_id`
- `subscription.templates.update`: `content`, `description`, `enabled`, `name`, `template_id`
- `subscriptions.access`: `subscription_id`
- `subscriptions.activate_quota`: `burnable`, `duration_h`, `gb`, `priority`, `schedule`, `subscription_id`
- `subscriptions.apply_template`: `subscription_id`, `template_id`
- `subscriptions.assign`: `node_id`, `subscription_id`
- `subscriptions.batch_activate_quota`: `burnable`, `duration_h`, `gb`, `priority`, `schedule`, `subscriptions`
- `subscriptions.batch_apply_template`: `subscriptions`, `template_id`
- `subscriptions.batch_assign`: `node_id`, `subscriptions`
- `subscriptions.batch_create`: `users`
- `subscriptions.batch_delete`: `subscriptions`
- `subscriptions.batch_unassign`: `node_id`, `subscriptions`
- `subscriptions.burn_quota`: `quota_id`, `subscription_id`
- `subscriptions.channels`: `subscription_id`
- `subscriptions.clear_route`: `inbound_id`, `subscription_id`
- `subscriptions.create`: `burnable`, `duration_h`, `gb`, `name`, `template_id`
- `subscriptions.create_empty`: `name`, `subscription_id`, `user_id`
- `subscriptions.get`: `subscription_id`
- `subscriptions.list`: `cursor`, `limit`, `query`
- `subscriptions.rotate_token`: `subscription_id`
- `subscriptions.set_access_group`: `access_group_id`, `subscription_id`
- `subscriptions.set_assignments`: `node_ids`, `subscription_id`
- `subscriptions.set_route`: `inbound_id`, `outbound_id`, `subscription_id`
- `subscriptions.set_user`: `subscription_id`, `user_id`
- `subscriptions.unassign`: `node_id`, `subscription_id`
- `system.backup`: `label`
- `vouchers.products.delete`: `product_id`, `provider_id`
- `vouchers.products.set`: `access_group_id`, `product_id`, `provider_id`
- `vouchers.redeem`: `subscription_token`, `token`
- `vouchers.redemptions.list`: `cursor`, `limit`, `provider_id`, `subscription_id`

