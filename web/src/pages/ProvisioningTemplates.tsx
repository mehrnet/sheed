import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type {
  ActionSpec,
  Manifest,
  ProvisioningTemplateSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { ErrorPanel, Loading } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { packagesHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";

export function ProvisioningTemplates(props: { manifest: Manifest; refresh: number; focus?: string }) {
  const [packages, setPackages] = createSignal<ProvisioningTemplateSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [editing, setEditing] = createSignal<string | null>(null);

  const importAction = () => props.manifest.actions.find((action) => action.id === "provisioning_templates.import");
  const deleteAction = () => props.manifest.actions.find((action) => action.id === "provisioning_templates.delete");

  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    const showSkeleton = packages().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const response = await runAction<{ templates: ProvisioningTemplateSummary[] }>("provisioning_templates.list", {});
      setPackages((current) => {
        const byId = new Map(current.map((pkg) => [pkg.template_id, pkg]));
        return response.templates.map((pkg) => byId.get(pkg.template_id) ?? pkg);
      });
    } catch (cause) {
      setError(errorMessage(cause));
      if (packages().length === 0) setPackages([]);
    } finally {
      inFlight = false;
      setLoading(false);
    }
  }

  onMount(() => void load());
  createEffect(
    on(
      () => props.refresh,
      () => void load(),
      { defer: true },
    ),
  );

  // Deep link: /packages/<id> opens that row's editor once it is loaded.
  createEffect(() => {
    const id = props.focus;
    if (!id || selectedAction()) return;
    const match = packages().find((item) => item.template_id === id);
    if (match) void editPackage(match);
  });

  function openAction(action: ActionSpec, values?: Record<string, unknown>) {
    setInitial(values);
    setSelectedAction(action);
  }

  function createPackage() {
    const action = importAction();
    if (action) openAction(action);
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
      openAction(action, {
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
    const action = deleteAction();
    if (action) openAction(action, { template_id: pkg.template_id });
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

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("catalog.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={packages().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="package" size={28} /></div>
              <h3>{t("catalog.emptyTitle")}</h3>
              <p>{t("catalog.emptyBody")}</p>
            </div>
          }
        >
          <section class="table-card">
            <p class="table-scroll-hint">
              <Icon name="arrow-right" class="directional" size={13} />
              {t("common.scrollTable")}
            </p>
            <div class="table-scroll">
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
                              <button
                                class="icon-button"
                                onClick={() => void editPackage(pkg)}
                                disabled={editing() === pkg.template_id}
                                title={t("catalog.edit")}
                                aria-label={t("catalog.edit")}
                              >
                                <Show
                                  when={editing() === pkg.template_id}
                                  fallback={<Icon name="code" size={16} />}
                                >
                                  <span class="spinner" />
                                </Show>
                              </button>
                            </Show>
                            <Show when={deleteAction()}>
                              <button
                                class="icon-button danger-hover"
                                onClick={() => removePackage(pkg)}
                                title={t("catalog.delete")}
                                aria-label={t("catalog.delete")}
                              >
                                <Icon name="x" size={17} />
                              </button>
                            </Show>
                          </div>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </section>
        </Show>
      </Show>

      <Show when={selectedAction()}>
        {(action) => (
          <ActionModal
            action={action()}
            initial={initial()}
            onClose={() => {
              setSelectedAction(null);
              if (props.focus) navigate("/provisioning_templates", true);
            }}
            onExecuted={() => void load()}
          />
        )}
      </Show>

    </div>
  );
}
