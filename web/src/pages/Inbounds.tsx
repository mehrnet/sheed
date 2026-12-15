import { createSignal, For, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type {
  InboundDetail,
  InboundOutbound,
  InboundSummary,
  Manifest,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { PageHeader } from "../components/PageHeader";
import { ActionModalHost, ResourceTable, RowActionButton } from "../components/ActionPage";
import { createActionList, createActionState } from "../actionPage";
import { inboundsHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";

export function Inbounds(props: { manifest: Manifest; refresh: number }) {
  const [editing, setEditing] = createSignal<string | null>(null);
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const { items: inbounds, loading, error, setError, load } =
    createActionList<InboundSummary>({
      fetchItems: async () =>
        (await runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {})).inbounds,
      key: (inbound) => inbound.inbound_id,
      refresh: () => props.refresh,
    });

  const importAction = () => actions.action("inbounds.import");
  const assignAction = () => actions.action("inbounds.assign");
  const enabledAction = () => actions.action("inbounds.set_enabled");
  const deleteAction = () => actions.action("inbounds.delete");

  function createInbound() {
    open(importAction());
  }

  function createFromPreset(preset: Record<string, unknown>) {
    open(importAction(), preset);
  }

  async function editInbound(inbound: InboundSummary) {
    const action = importAction();
    if (!action) return;
    setEditing(inbound.inbound_id);
    setError(null);
    try {
      const detail = await runAction<InboundDetail>("inbounds.get", {
        inbound_id: inbound.inbound_id,
      });
      open(action, {
        inbound_id: detail.inbound_id,
        name: detail.name,
        protocol: detail.protocol,
        settings: detail.settings,
        node_ids: detail.nodes,
        users: detail.users,
        enabled: detail.enabled,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setEditing(null);
    }
  }

  function assignInbound(inbound: InboundSummary) {
    open(assignAction(), { inbound_id: inbound.inbound_id, node_ids: inbound.nodes });
  }

  function toggleInbound(inbound: InboundSummary) {
    open(enabledAction(), {
      inbound_id: inbound.inbound_id,
      enabled: !inbound.enabled,
    });
  }

  function removeInbound(inbound: InboundSummary) {
    open(deleteAction(), { inbound_id: inbound.inbound_id });
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.inbounds")}
        info={t("inbounds.subtitle")}
        details={inboundsHintDetails()}
      >
        <Show when={importAction()}>
          {(action) => (
            <button class="primary" onClick={createInbound}>
              <Icon name="plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("inbounds.templates")} icon="code">
          <button class="menu-item" onClick={() => createFromPreset(wireguardPreset())}>
            <Icon name="shield" size={15} /> {t("inbounds.presetWireguard")}
          </button>
          <button
            class="menu-item"
            onClick={() => createFromPreset(shadowsocksPreset())}
          >
            <Icon name="globe" size={15} /> {t("inbounds.presetShadowsocks")}
          </button>
          <button
            class="menu-item"
            onClick={() => createFromPreset(hysteria2Preset())}
          >
            <Icon name="globe" size={15} /> {t("inbounds.presetHysteria2")}
          </button>
          <button
            class="menu-item"
            onClick={() => createFromPreset(trojanPreset())}
          >
            <Icon name="globe" size={15} /> {t("inbounds.presetTrojan")}
          </button>
          <button
            class="menu-item"
            onClick={() => createFromPreset(socksPreset())}
          >
            <Icon name="link" size={15} /> {t("inbounds.presetSocks")}
          </button>
          <button
            class="menu-item"
            onClick={() => createFromPreset(httpPreset())}
          >
            <Icon name="link" size={15} /> {t("inbounds.presetHttp")}
          </button>
          <button
            class="menu-item"
            onClick={() => createFromPreset(mixedPreset())}
          >
            <Icon name="link" size={15} /> {t("inbounds.presetMixed")}
          </button>
        </Menu>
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
        loadingLabel={t("inbounds.loading")}
        empty={inbounds().length === 0}
        emptyIcon="globe"
        emptyTitle={t("inbounds.emptyTitle")}
        emptyBody={t("inbounds.emptyBody")}
        tableClass="responsive-table"
      >
        <table>
                <thead>
                  <tr>
                    <th class="sticky-identity">{t("inbounds.colName")}</th>
                    <th>{t("inbounds.colProtocol")}</th>
                    <th>{t("inbounds.colStatus")}</th>
                    <th>{t("inbounds.colNodes")}</th>
                    <th>{t("inbounds.colOutbounds")}</th>
                    <th>{t("inbounds.colUsers")}</th>
                    <th>{t("inbounds.colUpdated")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={inbounds()}>
                    {(inbound) => (
                      <tr>
                        <td class="sticky-identity">
                          <div class="user-cell-copy">
                            <span class="strong">{inbound.name}</span>
                            <span class="user-cell-name mono">{inbound.inbound_id}</span>
                          </div>
                        </td>
                        <td data-label={t("inbounds.colProtocol")}>
                          <span class="mono strong">{protocolLabel(inbound.protocol)}</span>
                        </td>
                        <td data-label={t("inbounds.colStatus")}>
                          <span class={`node-status ${inbound.enabled ? "ok" : "bad"}`}>
                            <span class="status-dot" />
                            {inbound.enabled ? t("inbounds.enabled") : t("inbounds.disabled")}
                          </span>
                        </td>
                        <td data-label={t("inbounds.colNodes")}>
                          <Show when={inbound.nodes.length > 0} fallback={<span class="subtle">—</span>}>
                            <span class="mono" title={inbound.nodes.join(", ")}>
                              {num(inbound.nodes.length)}
                            </span>
                          </Show>
                        </td>
                        <td data-label={t("inbounds.colOutbounds")}>
                          <OutboundHealth outbounds={inbound.outbounds ?? []} />
                        </td>
                        <td data-label={t("inbounds.colUsers")}>
                          {t("inbounds.usersCount", {
                            enabled: num(inbound.enabled_users),
                            total: num(inbound.users),
                          })}
                        </td>
                        <td data-label={t("inbounds.colUpdated")}>{dateTime(inbound.updated_at)}</td>
                        <td class="row-action">
                          <div class="row-actions">
                            <Show when={importAction()}>
                              <RowActionButton
                                icon="code"
                                iconSize={16}
                                label={t("inbounds.edit")}
                                loading={editing() === inbound.inbound_id}
                                onClick={() => void editInbound(inbound)}
                              >
                                <span class="action-label">{t("inbounds.editShort")}</span>
                              </RowActionButton>
                            </Show>
                            <Show when={assignAction()}>
                              <RowActionButton
                                icon="link"
                                label={t("inbounds.assign")}
                                onClick={() => assignInbound(inbound)}
                              >
                                <span class="action-label">{t("inbounds.assignShort")}</span>
                              </RowActionButton>
                            </Show>
                            <Show when={enabledAction()}>
                              <RowActionButton
                                icon="power"
                                label={
                                  inbound.enabled ? t("inbounds.disable") : t("inbounds.enable")
                                }
                                onClick={() => toggleInbound(inbound)}
                              >
                                <span class="action-label">
                                  {inbound.enabled
                                    ? t("inbounds.disableShort")
                                    : t("inbounds.enableShort")}
                                </span>
                              </RowActionButton>
                            </Show>
                            <Show when={deleteAction()}>
                              <RowActionButton
                                icon="x"
                                label={t("inbounds.delete")}
                                danger
                                onClick={() => removeInbound(inbound)}
                              >
                                <span class="action-label">{t("inbounds.deleteShort")}</span>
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
        onExecuted={() => void load()}
      />
    </div>
  );
}

function wireguardPreset(): Record<string, unknown> {
  return {
    name: "wireguard",
    protocol: "wireguard",
    settings: {
      interface: {
        private_key: "",
        address: "10.66.0.1/24",
        listen_port: 51820,
      },
    },
    node_ids: [],
    users: [],
    enabled: true,
  };
}

function hysteria2Preset(): Record<string, unknown> {
  return {
    name: "hysteria2",
    protocol: "hysteria2",
    settings: {
      port: 443,
      cert_pem: "",
      key_pem: "",
      sni: "",
    },
    node_ids: [],
    users: [],
    enabled: true,
  };
}

function trojanPreset(): Record<string, unknown> {
  return {
    name: "trojan-ws",
    protocol: "trojan",
    settings: {
      port: 8443,
      transport: "websocket",
      ws: {
        host: "",
        path: "/trojan",
        client_host: "",
        client_port: 443,
        tls: true,
        listen: "0.0.0.0",
      },
      fallback: { host: "127.0.0.1", port: 80 },
    },
    node_ids: [],
    users: [],
    enabled: true,
  };
}

function socksPreset(): Record<string, unknown> {
  return {
    name: "socks5",
    protocol: "socks",
    settings: {
      port: 1080,
      listen: "127.0.0.1",
      auth: "none",
      udp: true,
    },
    node_ids: [],
    users: [],
    enabled: true,
  };
}

function httpPreset(): Record<string, unknown> {
  return {
    name: "http-proxy",
    protocol: "http",
    settings: {
      port: 8080,
      listen: "127.0.0.1",
      auth: "none",
    },
    node_ids: [],
    users: [],
    enabled: true,
  };
}

function mixedPreset(): Record<string, unknown> {
  return {
    name: "mixed-proxy",
    protocol: "mixed",
    settings: {
      port: 1080,
      listen: "127.0.0.1",
      auth: "none",
      udp: true,
    },
    node_ids: [],
    users: [],
    enabled: true,
  };
}

function shadowsocksPreset(): Record<string, unknown> {
  return {
    name: "shadowsocks",
    protocol: "shadowsocks",
    settings: {
      method: "2022-blake3-aes-128-gcm",
      port: 8388,
      mtu: 1500,
    },
    node_ids: [],
    users: [],
    enabled: true,
  };
}

/** Outbounds the inbound's users currently route through. */
function OutboundHealth(props: { outbounds: InboundOutbound[] }) {
  const disabled = () =>
    props.outbounds.filter((outbound) => !outbound.enabled).length;
  return (
    <Show
      when={props.outbounds.length > 0}
      fallback={<span class="subtle">—</span>}
    >
      <span
        class={`node-status ${disabled() > 0 ? "warn" : "ok"}`}
        title={props.outbounds
          .map(
            (outbound) =>
              `${outbound.outbound_id}${outbound.enabled ? "" : " (disabled)"}`,
          )
          .join("\n")}
      >
        <span class="status-dot" />
        {num(props.outbounds.length)}
        <Show when={disabled() > 0}>
          {" · "}
          {t("inbounds.outboundsDown", { count: num(disabled()) })}
        </Show>
      </span>
    </Show>
  );
}

function protocolLabel(protocol: string): string {
  switch (protocol) {
    case "wireguard":
      return "WireGuard";
    case "amneziawg":
      return "AmneziaWG";
    case "shadowsocks":
      return "Shadowsocks";
    case "hysteria2":
      return "Hysteria 2";
    case "openvpn":
      return "OpenVPN";
    case "l2tp":
      return "L2TP";
    default:
      return protocol;
  }
}
