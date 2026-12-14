import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { navigate } from "../router";
import { errorMessage, runAction } from "../api";
import type { ActionSpec, Manifest, OutboundDetail, OutboundSummary } from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { ErrorPanel, Loading } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { outboundsHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";

export function Outbounds(props: { manifest: Manifest; refresh: number; focus?: string }) {
  const [outbounds, setOutbounds] = createSignal<OutboundSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [editing, setEditing] = createSignal<string | null>(null);

  const importAction = () => props.manifest.actions.find((action) => action.id === "outbounds.import");
  const assignAction = () => props.manifest.actions.find((action) => action.id === "outbounds.assign");
  const enabledAction = () => props.manifest.actions.find((action) => action.id === "outbounds.set_enabled");
  const deleteAction = () => props.manifest.actions.find((action) => action.id === "outbounds.delete");

  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    const showSkeleton = outbounds().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const response = await runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {});
      setOutbounds((current) => {
        // Keep unchanged rows so keyed <For> does not rebuild them.
        const byId = new Map(current.map((outbound) => [outbound.outbound_id, outbound]));
        return response.outbounds.map(
          (outbound) => byId.get(outbound.outbound_id) ?? outbound,
        );
      });
    } catch (cause) {
      setError(errorMessage(cause));
      if (outbounds().length === 0) setOutbounds([]);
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

  // Deep link: /outbounds/<id> opens that row's editor once it is loaded.
  createEffect(() => {
    const id = props.focus;
    if (!id || selectedAction()) return;
    const match = outbounds().find((item) => item.outbound_id === id);
    if (match) void editOutbound(match);
  });

  function openAction(action: ActionSpec, values?: Record<string, unknown>) {
    setInitial(values);
    setSelectedAction(action);
  }

  function createOutbound() {
    const action = importAction();
    if (action) openAction(action);
  }

  async function editOutbound(outbound: OutboundSummary) {
    const action = importAction();
    if (!action) return;
    setEditing(outbound.outbound_id);
    setError(null);
    try {
      const detail = await runAction<OutboundDetail>("outbounds.get", {
        outbound_id: outbound.outbound_id,
      });
      openAction(action, {
        outbound_id: detail.outbound_id,
        name: detail.name,
        protocol: detail.protocol,
        settings: detail.settings,
        node_ids: detail.nodes,
        enabled: detail.enabled,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setEditing(null);
    }
  }

  function assignOutbound(outbound: OutboundSummary) {
    const action = assignAction();
    if (action) openAction(action, { outbound_id: outbound.outbound_id, node_ids: outbound.nodes });
  }

  function toggleOutbound(outbound: OutboundSummary) {
    const action = enabledAction();
    if (action) {
      openAction(action, { outbound_id: outbound.outbound_id, enabled: !outbound.enabled });
    }
  }

  function removeOutbound(outbound: OutboundSummary) {
    const action = deleteAction();
    if (action) openAction(action, { outbound_id: outbound.outbound_id });
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.outbounds")}
        info={t("outbounds.subtitle")}
        details={outboundsHintDetails()}
      >
        <Show when={importAction()}>
          {(action) => (
            <button class="primary" onClick={createOutbound}>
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
        <Loading label={t("outbounds.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={outbounds().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="link" size={28} /></div>
              <h3>{t("outbounds.emptyTitle")}</h3>
              <p>{t("outbounds.emptyBody")}</p>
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
                    <th class="sticky-identity">{t("outbounds.colName")}</th>
                    <th>{t("outbounds.colProtocol")}</th>
                    <th>{t("outbounds.colStatus")}</th>
                    <th>{t("outbounds.colNodes")}</th>
                    <th>{t("outbounds.colGeneration")}</th>
                    <th>{t("outbounds.colUpdated")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={outbounds()}>
                    {(outbound) => (
                      <tr>
                        <td class="sticky-identity">
                          <div class="user-cell-copy">
                            <span class="strong">{outbound.name}</span>
                            <span class="user-cell-name mono">{outbound.outbound_id}</span>
                          </div>
                        </td>
                        <td>
                          <span class="mono strong">{protocolLabel(outbound.protocol)}</span>
                        </td>
                        <td>
                          <span class={`node-status ${outbound.enabled ? "ok" : "bad"}`}>
                            <span class="status-dot" />
                            {outbound.enabled
                              ? t("outbounds.enabled")
                              : t("outbounds.disabled")}
                          </span>
                        </td>
                        <td>
                          <Show
                            when={outbound.nodes.length > 0}
                            fallback={<span class="subtle">—</span>}
                          >
                            <span class="mono" title={outbound.nodes.join(", ")}>
                              {num(outbound.nodes.length)}
                            </span>
                          </Show>
                        </td>
                        <td class="mono subtle">{num(outbound.generation)}</td>
                        <td>{dateTime(outbound.updated_at)}</td>
                        <td class="row-action">
                          <div class="row-actions">
                            <Show when={importAction()}>
                              <button
                                class="icon-button"
                                onClick={() => void editOutbound(outbound)}
                                disabled={editing() === outbound.outbound_id}
                                title={t("outbounds.edit")}
                                aria-label={t("outbounds.edit")}
                              >
                                <Show
                                  when={editing() === outbound.outbound_id}
                                  fallback={<Icon name="code" size={16} />}
                                >
                                  <span class="spinner" />
                                </Show>
                              </button>
                            </Show>
                            <Show when={assignAction()}>
                              <button
                                class="icon-button"
                                onClick={() => assignOutbound(outbound)}
                                title={t("outbounds.assign")}
                                aria-label={t("outbounds.assign")}
                              >
                                <Icon name="link" size={17} />
                              </button>
                            </Show>
                            <Show when={enabledAction()}>
                              <button
                                class="icon-button"
                                onClick={() => toggleOutbound(outbound)}
                                title={
                                  outbound.enabled
                                    ? t("outbounds.disable")
                                    : t("outbounds.enable")
                                }
                                aria-label={
                                  outbound.enabled
                                    ? t("outbounds.disable")
                                    : t("outbounds.enable")
                                }
                              >
                                <Icon name="power" size={17} />
                              </button>
                            </Show>
                            <Show when={deleteAction()}>
                              <button
                                class="icon-button danger-hover"
                                onClick={() => removeOutbound(outbound)}
                                title={t("outbounds.delete")}
                                aria-label={t("outbounds.delete")}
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
              if (props.focus) navigate("/outbounds", true);
            }}
            onExecuted={() => void load()}
          />
        )}
      </Show>
    </div>
  );
}

function protocolLabel(protocol: string): string {
  switch (protocol) {
    case "direct":
      return "Direct";
    case "wireguard":
      return "WireGuard";
    case "amneziawg":
      return "AmneziaWG";
    case "openvpn":
      return "OpenVPN";
    case "l2tp":
      return "L2TP";
    default:
      return protocol;
  }
}
