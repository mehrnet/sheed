import { For, Show } from "solid-js";
import { runAction } from "../api";
import type { ActionSpec, Manifest, Principal } from "../types";
import { ActionModalHost, ResourceTable, RowActionButton } from "../components/ActionPage";
import { createActionList, createActionState } from "../actionPage";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { dateTime, t, tOr } from "../i18n";

interface PanelAdmin {
  admin_id: number;
  username: string;
  role: string;
  disabled: boolean;
  permissions: string[];
  own_permissions: string[];
  created_at: number;
  password_changed_at: number | null;
  mfa_enabled: boolean;
}

export function Admins(props: { manifest: Manifest; refresh: number }) {
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const { items: admins, loading, error, setError, load } = createActionList<PanelAdmin>({
    fetchItems: async () =>
      (await runAction<{ admins: PanelAdmin[] }>("panel.admins.list", {})).admins,
    key: (admin) => String(admin.admin_id),
    refresh: () => props.refresh,
  });
  const createAction = () => actions.action("panel.admins.create");
  const updateAction = () => actions.action("panel.admins.update");
  const resetAction = () => actions.action("panel.admins.password.reset");
  const deleteAction = () => actions.action("panel.admins.delete");
  const principal = (): Principal => props.manifest.principal;

  function editAdmin(admin: PanelAdmin): void {
    const action: ActionSpec | undefined = updateAction();
    if (!action) return;
    open(action, {
      admin_id: admin.admin_id,
      permissions: admin.permissions,
      own_permissions: admin.own_permissions,
      disabled: admin.disabled,
    });
  }

  function resetPassword(admin: PanelAdmin): void {
    const action: ActionSpec | undefined = resetAction();
    if (!action) return;
    open(action, { admin_id: admin.admin_id });
  }

  function removeAdmin(admin: PanelAdmin): void {
    const action: ActionSpec | undefined = deleteAction();
    if (!action) return;
    open(action, { admin_id: admin.admin_id });
  }

  const scopeSummary = (admin: PanelAdmin) => {
    if (admin.permissions.includes("*")) return "*";
    const parts = admin.permissions.length > 0 ? admin.permissions : ["—"];
    return parts.join(" · ");
  };

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.panel")}
        info={t("admins.subtitle")}
      >
        <Show when={createAction()}>
          {(action) => (
            <button class="primary" onClick={() => open(action())}>
              <Icon name="user-plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <button class="secondary" onClick={() => void load()}>
          <Icon name="refresh" size={16} /> {t("common.refresh")}
        </button>
      </PageHeader>

      <ResourceTable
        loading={loading()}
        error={error()}
        retry={() => void load()}
        loadingLabel={t("admins.loading")}
        empty={admins().length === 0}
        emptyIcon="shield"
        emptyTitle={t("admins.emptyTitle")}
        emptyBody={t("admins.emptyBody")}
        tableClass="responsive-table"
      >
        <table>
          <thead>
            <tr>
              <th class="sticky-identity">{t("admins.colAdmin")}</th>
              <th>{t("admins.colRole")}</th>
              <th>{t("admins.colScopes")}</th>
              <th>{t("admins.colStatus")}</th>
              <th>{t("admins.colCreated")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            <For each={admins()}>
              {(admin) => (
                <tr>
                  <td class="sticky-identity">
                    <span class="cell-with-icon">
                      <span class="cell-icon"><Icon name="user" size={15} /></span>
                      <span class="user-cell-copy">
                        <span class="strong">{admin.username}</span>
                        <span class="user-cell-name mono">#{admin.admin_id}</span>
                      </span>
                    </span>
                  </td>
                  <td>{admin.role}</td>
                  <td>
                    <span class="mono small" title={admin.permissions.join(", ")}>
                      {scopeSummary(admin)}
                    </span>
                    <Show when={admin.own_permissions.length > 0}>
                      <div class="muted small">
                        own: {admin.own_permissions.join(" · ")}
                      </div>
                    </Show>
                  </td>
                  <td>
                    <span class={`node-status ${admin.disabled ? "bad" : "ok"}`}>
                      <span class="status-dot" />
                      {admin.disabled ? t("admins.disabled") : t("admins.active")}
                    </span>
                  </td>
                  <td>{dateTime(admin.created_at)}</td>
                  <td class="row-action">
                    <div class="row-actions">
                      <Show when={updateAction()}>
                        <RowActionButton icon="settings" label={t("common.edit")} onClick={() => editAdmin(admin)}>
                          <span class="action-label">{t("common.edit")}</span>
                        </RowActionButton>
                      </Show>
                      <Show when={admin.admin_id !== principal().user_id && resetAction()}>
                        <RowActionButton icon="key" label={t("admins.reset")} onClick={() => resetPassword(admin)}>
                          <span class="action-label">{t("admins.reset")}</span>
                        </RowActionButton>
                      </Show>
                      <Show when={admin.admin_id !== principal().user_id && deleteAction() && admin.role !== "owner"}>
                        <RowActionButton
                          icon="trash"
                          label={t("admins.delete")}
                          danger
                          onClick={() => removeAdmin(admin)}
                        >
                          <span class="action-label">{t("admins.delete")}</span>
                        </RowActionButton>
                      </Show>
                    </div>
                  </td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </ResourceTable>

      <ActionModalHost
        action={selectedAction()}
        initial={initial()}
        onClose={close}
        onExecuted={() => {
          setError(null);
          void load();
        }}
      />
    </div>
  );
}
