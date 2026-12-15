import { createEffect, createSignal, For, Show } from "solid-js";
import { navigate } from "../router";
import { errorMessage, runAction } from "../api";
import type { Manifest, OutboundDetail, OutboundSummary } from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { PageHeader } from "../components/PageHeader";
import { ActionModalHost, ResourceTable, RowActionButton } from "../components/ActionPage";
import { createActionList, createActionState } from "../actionPage";
import { outboundsHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";

export function Outbounds(props: { manifest: Manifest; refresh: number; focus?: string }) {
  const [editing, setEditing] = createSignal<string | null>(null);
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const { items: outbounds, loading, error, setError, load } =
    createActionList<OutboundSummary>({
      fetchItems: async () =>
        (await runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {})).outbounds,
      key: (outbound) => outbound.outbound_id,
      refresh: () => props.refresh,
    });

  const importAction = () => actions.action("outbounds.import");
  const assignAction = () => actions.action("outbounds.assign");
  const enabledAction = () => actions.action("outbounds.set_enabled");
  const deleteAction = () => actions.action("outbounds.delete");

  // Deep link: /outbounds/<id> opens that row's editor once it is loaded.
  createEffect(() => {
    const id = props.focus;
    if (!id || selectedAction()) return;
    const match = outbounds().find((item) => item.outbound_id === id);
    if (match) void editOutbound(match);
  });

  function createOutbound() {
    open(importAction());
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
      open(action, {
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
    open(assignAction(), { outbound_id: outbound.outbound_id, node_ids: outbound.nodes });
  }

  function toggleOutbound(outbound: OutboundSummary) {
    open(enabledAction(), {
      outbound_id: outbound.outbound_id,
      enabled: !outbound.enabled,
    });
  }

  function removeOutbound(outbound: OutboundSummary) {
    open(deleteAction(), { outbound_id: outbound.outbound_id });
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

      <ResourceTable
        loading={loading()}
        error={error()}
        retry={() => void load()}
        loadingLabel={t("outbounds.loading")}
        empty={outbounds().length === 0}
        emptyIcon="link"
        emptyTitle={t("outbounds.emptyTitle")}
        emptyBody={t("outbounds.emptyBody")}
      >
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
                              <RowActionButton
                                icon="code"
                                iconSize={16}
                                label={t("outbounds.edit")}
                                loading={editing() === outbound.outbound_id}
                                onClick={() => void editOutbound(outbound)}
                              />
                            </Show>
                            <Show when={assignAction()}>
                              <RowActionButton
                                icon="link"
                                label={t("outbounds.assign")}
                                onClick={() => assignOutbound(outbound)}
                              />
                            </Show>
                            <Show when={enabledAction()}>
                              <RowActionButton
                                icon="power"
                                label={
                                  outbound.enabled
                                    ? t("outbounds.disable")
                                    : t("outbounds.enable")
                                }
                                onClick={() => toggleOutbound(outbound)}
                              />
                            </Show>
                            <Show when={deleteAction()}>
                              <RowActionButton
                                icon="x"
                                label={t("outbounds.delete")}
                                danger
                                onClick={() => removeOutbound(outbound)}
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
          if (props.focus) navigate("/outbounds", true);
        }}
        onExecuted={() => void load()}
      />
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
