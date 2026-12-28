import { createEffect, createSignal, For, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type {
  Manifest,
  ProvisioningTemplateSummary,
} from "../types";
import { CatalogHeader } from "../components/CatalogHeader";
import { ActionModalHost, ResourceTable, RowActionButton } from "../components/ActionPage";
import { createActionList, createActionState } from "../actionPage";
import { catalogHintDetails } from "../hints";
import { dateTime, num, t } from "../i18n";
import { bytes } from "../components/ui";

export function ProvisioningTemplates(props: { manifest: Manifest; refresh: number; focus?: string }) {
  const [editing, setEditing] = createSignal<string | null>(null);
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const { items: templates, loading, error, setError, load } =
    createActionList<ProvisioningTemplateSummary>({
      fetchItems: async () =>
        (
          await runAction<{ templates: ProvisioningTemplateSummary[] }>(
            "provisioning_templates.list",
            {},
          )
        ).templates,
      key: (template) => template.template_id,
      refresh: () => props.refresh,
    });

  const importAction = () => actions.action("provisioning_templates.import");
  const deleteAction = () => actions.action("provisioning_templates.delete");

  // Deep link: /provisioning_templates/<id> opens that row's editor once it is loaded.
  createEffect(() => {
    const id = props.focus;
    if (!id || selectedAction()) return;
    const match = templates().find((item) => item.template_id === id);
    if (match) void editTemplate(match);
  });

  function createTemplate() {
    open(importAction());
  }

  async function editTemplate(template: ProvisioningTemplateSummary) {
    const action = importAction();
    if (!action) return;
    setEditing(template.template_id);
    setError(null);
    try {
      const detail = await runAction<ProvisioningTemplateSummary>("provisioning_templates.get", {
        template_id: template.template_id,
      });
      open(action, {
        template_id: detail.template_id,
        name: detail.name,
        description: detail.description,
        quota_bytes: detail.quota_bytes,
        validity_seconds: detail.validity_seconds,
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

  function removeTemplate(template: ProvisioningTemplateSummary) {
    open(deleteAction(), { template_id: template.template_id });
  }

  return (
    <div class="stack">
      <CatalogHeader
        title={t("nav.provisioning_templates")}
        info={t("catalog.subtitle")}
        details={catalogHintDetails()}
        primaryAction={importAction()}
        onCreate={createTemplate}
        onRefresh={() => void load()}
      />

      <ResourceTable
        loading={loading()}
        error={error()}
        retry={() => void load()}
        loadingLabel={t("catalog.loading")}
        empty={templates().length === 0}
        emptyIcon="template"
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
                  <For each={templates()}>
                    {(template) => (
                      <tr>
                        <td class="sticky-identity">
                          <div class="user-cell-copy">
                            <span class="strong">{template.name}</span>
                            <span class="user-cell-name mono">{template.template_id}</span>
                            <Show when={template.description}>
                              <span class="subtle small">{template.description}</span>
                            </Show>
                          </div>
                        </td>
                        <td>
                          <span class={`node-status ${template.enabled ? "ok" : "bad"}`}>
                            <span class="status-dot" />
                            {template.enabled
                              ? t("catalog.enabled")
                              : t("catalog.disabled")}
                          </span>
                        </td>
                        <td>
                          <Show
                            when={template.quota_bytes !== null}
                            fallback={<span class="subtle">{t("catalog.noQuota")}</span>}
                          >
                            <span class="mono">
                              {template.quota_bytes === 0
                                ? t("catalog.unlimited")
                                : bytes(template.quota_bytes ?? 0)}
                            </span>
                            <span class="subtle small">
                              {" · "}
                              {template.validity_seconds
                                ? t("time.days", {
                                    count: num(
                                      Math.max(
                                        1,
                                        Math.round((template.validity_seconds ?? 0) / 86_400),
                                      ),
                                    ),
                                  })
                                : t("catalog.neverExpires")}
                            </span>
                          </Show>
                        </td>
                        <td>
                          <span class="mono" title={template.access_group_id}>
                            {template.access_group_id}
                          </span>
                        </td>
                        <td>{dateTime(template.updated_at)}</td>
                        <td class="row-action">
                          <div class="row-actions">
                            <Show when={importAction()}>
                              <RowActionButton
                                icon="code"
                                iconSize={16}
                                label={t("catalog.edit")}
                                loading={editing() === template.template_id}
                                onClick={() => void editTemplate(template)}
                              />
                            </Show>
                            <Show when={deleteAction()}>
                              <RowActionButton
                                icon="x"
                                label={t("catalog.delete")}
                                danger
                                onClick={() => removeTemplate(template)}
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
