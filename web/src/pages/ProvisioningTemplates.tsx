import { createEffect, createSignal, For, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type {
  Manifest,
  ProvisioningTemplateSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { PageHeader } from "../components/PageHeader";
import { ActionModalHost, ResourceTable, RowActionButton } from "../components/ActionPage";
import { createActionList, createActionState } from "../actionPage";
import { packagesHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";

export function ProvisioningTemplates(props: { manifest: Manifest; refresh: number; focus?: string }) {
  const [editing, setEditing] = createSignal<string | null>(null);
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const { items: packages, loading, error, setError, load } =
    createActionList<ProvisioningTemplateSummary>({
      fetchItems: async () =>
        (
          await runAction<{ templates: ProvisioningTemplateSummary[] }>(
            "provisioning_templates.list",
            {},
          )
        ).templates,
      key: (pkg) => pkg.template_id,
      refresh: () => props.refresh,
    });

  const importAction = () => actions.action("provisioning_templates.import");
  const deleteAction = () => actions.action("provisioning_templates.delete");

  // Deep link: /packages/<id> opens that row's editor once it is loaded.
  createEffect(() => {
    const id = props.focus;
    if (!id || selectedAction()) return;
    const match = packages().find((item) => item.template_id === id);
    if (match) void editPackage(match);
  });

  function createPackage() {
    open(importAction());
  }

  async function editPackage(pkg: ProvisioningTemplateSummary) {
    const action = importAction();
    if (!action) return;
    setEditing(pkg.template_id);
    setError(null);
    try {
      const detail = await runAction<ProvisioningTemplateSummary>("provisioning_templates.get", {
        template_id: pkg.template_id,
      });
      open(action, {
        template_id: detail.template_id,
        name: detail.name,
        description: detail.description,
        quota_gb: detail.quota_gb,
        duration_h: detail.duration_h,
        device_limit: detail.device_limit,
        burnable: detail.burnable,
        access_group_id: detail.access_group_id,
        enabled: detail.enabled,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setEditing(null);
    }
  }

  function removePackage(pkg: ProvisioningTemplateSummary) {
    open(deleteAction(), { template_id: pkg.template_id });
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.provisioning_templates")}
        info={t("catalog.subtitle")}
        details={packagesHintDetails()}
      >
        <Show when={importAction()}>
          {(action) => (
            <button class="primary" onClick={createPackage}>
              <Icon name="plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("common.moreActions")}>
          <button class="menu-item" onClick={() => void load()}>
            <Icon name="refresh" size={15} /> {t("common.refresh")}
          </button>
        </Menu>
      </PageHeader>

      <ResourceTable
        loading={loading()}
        error={error()}
        retry={() => void load()}
        loadingLabel={t("catalog.loading")}
        empty={packages().length === 0}
        emptyIcon="package"
        emptyTitle={t("catalog.emptyTitle")}
        emptyBody={t("catalog.emptyBody")}
      >
        <table>
                <thead>
                  <tr>
                    <th class="sticky-identity">{t("catalog.colName")}</th>
                    <th>{t("catalog.colStatus")}</th>
                    <th>{t("catalog.colQuota")}</th>
                    <th>{t("catalog.colAccessGroup")}</th>
                    <th>{t("catalog.colUpdated")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={packages()}>
                    {(pkg) => (
                      <tr>
                        <td class="sticky-identity">
                          <div class="user-cell-copy">
                            <span class="strong">{pkg.name}</span>
                            <span class="user-cell-name mono">{pkg.template_id}</span>
                            <Show when={pkg.description}>
                              <span class="subtle small">{pkg.description}</span>
                            </Show>
                          </div>
                        </td>
                        <td>
                          <span class={`node-status ${pkg.enabled ? "ok" : "bad"}`}>
                            <span class="status-dot" />
                            {pkg.enabled
                              ? t("catalog.enabled")
                              : t("catalog.disabled")}
                          </span>
                        </td>
                        <td>
                          <Show
                            when={pkg.quota_gb > 0}
                            fallback={<span class="subtle">{t("catalog.noQuota")}</span>}
                          >
                            <span class="mono">
                              {num(pkg.quota_gb)} {t("catalog.gib")}
                            </span>
                            <Show when={pkg.duration_h > 0}>
                              <span class="subtle small">
                                {" · "}
                                {t("time.days", {
                                  count: num(Math.round(pkg.duration_h / 24)),
                                })}
                              </span>
                            </Show>
                          </Show>
                        </td>
                        <td>
                          <span class="mono" title={pkg.access_group_id}>
                            {pkg.access_group_id}
                          </span>
                        </td>
                        <td>{dateTime(pkg.updated_at)}</td>
                        <td class="row-action">
                          <div class="row-actions">
                            <Show when={importAction()}>
                              <RowActionButton
                                icon="code"
                                iconSize={16}
                                label={t("catalog.edit")}
                                loading={editing() === pkg.template_id}
                                onClick={() => void editPackage(pkg)}
                              />
                            </Show>
                            <Show when={deleteAction()}>
                              <RowActionButton
                                icon="x"
                                label={t("catalog.delete")}
                                danger
                                onClick={() => removePackage(pkg)}
                              />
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
        onClose={() => {
          close();
          if (props.focus) navigate("/provisioning_templates", true);
        }}
        onExecuted={() => void load()}
      />

    </div>
  );
}
