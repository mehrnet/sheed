import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type {
  ActionSpec,
  InboundSummary,
  Manifest,
  OutboundSummary,
  UserTemplateSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { ErrorPanel, Loading } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { packagesHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export function UserTemplates(props: { manifest: Manifest; refresh: number; focus?: string }) {
  const [packages, setPackages] = createSignal<UserTemplateSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [editing, setEditing] = createSignal<string | null>(null);
  const [accessTarget, setAccessTarget] = createSignal<UserTemplateSummary | null>(null);

  const importAction = () => props.manifest.actions.find((action) => action.id === "user_templates.import");
  const accessAction = () => props.manifest.actions.find((action) => action.id === "user_templates.set_access");
  const deleteAction = () => props.manifest.actions.find((action) => action.id === "user_templates.delete");

  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    const showSkeleton = packages().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const response = await runAction<{ templates: UserTemplateSummary[] }>("user_templates.list", {});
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

  async function editPackage(pkg: UserTemplateSummary) {
    const action = importAction();
    if (!action) return;
    setEditing(pkg.template_id);
    setError(null);
    try {
      const detail = await runAction<UserTemplateSummary>("user_templates.get", {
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
        inbound_ids: detail.inbound_ids,
        outbound_ids: detail.outbound_ids,
        enabled: detail.enabled,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setEditing(null);
    }
  }

  function removePackage(pkg: UserTemplateSummary) {
    const action = deleteAction();
    if (action) openAction(action, { template_id: pkg.template_id });
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.packages")}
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
                    <th>{t("catalog.colInbounds")}</th>
                    <th>{t("catalog.colOutbounds")}</th>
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
                          <Show
                            when={pkg.inbound_ids.length > 0}
                            fallback={<span class="subtle">—</span>}
                          >
                            <span class="mono" title={pkg.inbound_ids.join(", ")}>
                              {num(pkg.inbound_ids.length)}
                            </span>
                          </Show>
                        </td>
                        <td>
                          <Show
                            when={pkg.outbound_ids.length > 0}
                            fallback={<span class="subtle">—</span>}
                          >
                            <span class="mono" title={pkg.outbound_ids.join(", ")}>
                              {num(pkg.outbound_ids.length)}
                            </span>
                          </Show>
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
                            <Show when={accessAction()}>
                              <button
                                class="icon-button"
                                onClick={() => setAccessTarget(pkg)}
                                title={t("catalog.setAccess")}
                                aria-label={t("catalog.setAccess")}
                              >
                                <Icon name="shield" size={17} />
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
              if (props.focus) navigate("/user_templates", true);
            }}
            onExecuted={() => void load()}
          />
        )}
      </Show>

      <Show when={accessTarget()}>
        {(pkg) => (
          <AccessModal
            pkg={pkg()}
            onClose={() => setAccessTarget(null)}
            onSaved={() => void load()}
          />
        )}
      </Show>
    </div>
  );
}

/**
 * Picks the inbounds and outbounds a template allows. Uses `user_templates.set_access`
 * so the panel stays the single source of truth.
 */
function AccessModal(props: {
  pkg: UserTemplateSummary;
  onClose: () => void;
  onSaved: () => void;
}) {
  const id = newModalId("access");
  const [inbounds, setInbounds] = createSignal<InboundSummary[]>([]);
  const [outbounds, setOutbounds] = createSignal<OutboundSummary[]>([]);
  const [selectedInbounds, setSelectedInbounds] = createSignal<string[]>([
    ...props.pkg.inbound_ids,
  ]);
  const [selectedOutbounds, setSelectedOutbounds] = createSignal<string[]>([
    ...props.pkg.outbound_ids,
  ]);
  const [loading, setLoading] = createSignal(true);
  const [saving, setSaving] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id)) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
    void (async () => {
      try {
        const [inboundList, outboundList] = await Promise.all([
          runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {}),
          runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {}),
        ]);
        setInbounds(inboundList.inbounds);
        setOutbounds(outboundList.outbounds);
      } catch (cause) {
        setError(errorMessage(cause));
      } finally {
        setLoading(false);
      }
    })();
  });

  function toggle(list: string[], value: string): string[] {
    return list.includes(value) ? list.filter((item) => item !== value) : [...list, value];
  }

  async function save() {
    setSaving(true);
    setError(null);
    try {
      await runAction("user_templates.set_access", {
        template_id: props.pkg.template_id,
        inbound_ids: selectedInbounds(),
        outbound_ids: selectedOutbounds(),
      });
      showToast(t("catalog.accessSaved"), { duration: 3_000 });
      props.onSaved();
      props.onClose();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal action-modal" role="dialog" aria-modal="true">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="shield" size={22} /></span>
          <div class="modal-bar-copy">
            <h2>{t("catalog.accessTitle", { name: props.pkg.name })}</h2>
            <p>{t("catalog.accessHint")}</p>
          </div>
          <div class="modal-bar-actions">
            <button
              class="primary"
              onClick={() => void save()}
              disabled={saving() || loading()}
            >
              <Show when={saving()} fallback={<>{t("common.save")}<Icon name="check" size={16} /></>}>
                <span class="spinner" />
              </Show>
            </button>
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <Show when={error()}>
            <div class="error-panel" role="alert">
              <div class="error-icon"><Icon name="alert" size={22} /></div>
              <div class="error-copy"><strong>{t("action.failed")}</strong><p>{error()}</p></div>
            </div>
          </Show>
          <Show when={loading()} fallback={
            <div class="grant-columns">
              <section>
                <h3 class="grant-heading">{t("catalog.inboundsHeading")}</h3>
                <Show
                  when={inbounds().length > 0}
                  fallback={<p class="muted small">{t("catalog.noInbounds")}</p>}
                >
                  <For each={inbounds()}>
                    {(inbound) => (
                      <label class="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedInbounds().includes(inbound.inbound_id)}
                          onChange={() =>
                            setSelectedInbounds((current) =>
                              toggle(current, inbound.inbound_id),
                            )
                          }
                        />
                        <span>
                          {inbound.name}
                          <span class="subtle small mono"> {inbound.protocol}</span>
                        </span>
                      </label>
                    )}
                  </For>
                </Show>
              </section>
              <section>
                <h3 class="grant-heading">{t("catalog.outboundsHeading")}</h3>
                <Show
                  when={outbounds().length > 0}
                  fallback={<p class="muted small">{t("catalog.noOutbounds")}</p>}
                >
                  <For each={outbounds()}>
                    {(outbound) => (
                      <label class="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedOutbounds().includes(outbound.outbound_id)}
                          onChange={() =>
                            setSelectedOutbounds((current) =>
                              toggle(current, outbound.outbound_id),
                            )
                          }
                        />
                        <span>
                          {outbound.name}
                          <span class="subtle small mono"> {outbound.protocol}</span>
                        </span>
                      </label>
                    )}
                  </For>
                </Show>
              </section>
            </div>
          }>
            <Loading label={t("catalog.loadingAccess")} rows={3} />
          </Show>
        </div>
      </div>
    </div>
  );
}
