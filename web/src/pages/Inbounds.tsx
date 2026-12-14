import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type {
  ActionSpec,
  InboundDetail,
  InboundOutbound,
  InboundSummary,
  Manifest,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { ErrorPanel, Loading } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { inboundsHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";

export function Inbounds(props: { manifest: Manifest; refresh: number }) {
  const [inbounds, setInbounds] = createSignal<InboundSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [editing, setEditing] = createSignal<string | null>(null);

  const importAction = () => props.manifest.actions.find((action) => action.id === "inbounds.import");
  const assignAction = () => props.manifest.actions.find((action) => action.id === "inbounds.assign");
  const enabledAction = () => props.manifest.actions.find((action) => action.id === "inbounds.set_enabled");
  const deleteAction = () => props.manifest.actions.find((action) => action.id === "inbounds.delete");

  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    const showSkeleton = inbounds().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const response = await runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {});
      setInbounds((current) => {
        const byId = new Map(current.map((inbound) => [inbound.inbound_id, inbound]));
        return response.inbounds.map((inbound) => byId.get(inbound.inbound_id) ?? inbound);
      });
    } catch (cause) {
      setError(errorMessage(cause));
      if (inbounds().length === 0) setInbounds([]);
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

  function openAction(action: ActionSpec, values?: Record<string, unknown>) {
    setInitial(values);
    setSelectedAction(action);
  }

  function createInbound() {
    const action = importAction();
    if (action) openAction(action);
  }

  function createFromPreset(preset: Record<string, unknown>) {
    const action = importAction();
    if (action) openAction(action, preset);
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
      openAction(action, {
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
    const action = assignAction();
    if (action) openAction(action, { inbound_id: inbound.inbound_id, node_ids: inbound.nodes });
  }

  function toggleInbound(inbound: InboundSummary) {
    const action = enabledAction();
    if (action) {
      openAction(action, { inbound_id: inbound.inbound_id, enabled: !inbound.enabled });
    }
  }

  function removeInbound(inbound: InboundSummary) {
    const action = deleteAction();
    if (action) openAction(action, { inbound_id: inbound.inbound_id });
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

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("inbounds.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={inbounds().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="globe" size={28} /></div>
              <h3>{t("inbounds.emptyTitle")}</h3>
              <p>{t("inbounds.emptyBody")}</p>
            </div>
          }
        >
          <section class="table-card responsive-table">
            <p class="table-scroll-hint">
              <Icon name="arrow-right" class="directional" size={13} />
              {t("common.scrollTable")}
            </p>
            <div class="table-scroll">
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
                              <button
                                class="icon-button"
                                onClick={() => void editInbound(inbound)}
                                disabled={editing() === inbound.inbound_id}
                                title={t("inbounds.edit")}
                                aria-label={t("inbounds.edit")}
                              >
                                <Show
                                  when={editing() === inbound.inbound_id}
                                  fallback={<Icon name="code" size={16} />}
                                >
                                  <span class="spinner" />
                                </Show>
                                <span class="action-label">{t("inbounds.editShort")}</span>
                              </button>
                            </Show>
                            <Show when={assignAction()}>
                              <button
                                class="icon-button"
                                onClick={() => assignInbound(inbound)}
                                title={t("inbounds.assign")}
                                aria-label={t("inbounds.assign")}
                              >
                                <Icon name="link" size={17} />
                                <span class="action-label">{t("inbounds.assignShort")}</span>
                              </button>
                            </Show>
                            <Show when={enabledAction()}>
                              <button
                                class="icon-button"
                                onClick={() => toggleInbound(inbound)}
                                title={inbound.enabled ? t("inbounds.disable") : t("inbounds.enable")}
                                aria-label={inbound.enabled ? t("inbounds.disable") : t("inbounds.enable")}
                              >
                                <Icon name="power" size={17} />
                                <span class="action-label">
                                  {inbound.enabled ? t("inbounds.disableShort") : t("inbounds.enableShort")}
                                </span>
                              </button>
                            </Show>
                            <Show when={deleteAction()}>
                              <button
                                class="icon-button danger-hover"
                                onClick={() => removeInbound(inbound)}
                                title={t("inbounds.delete")}
                                aria-label={t("inbounds.delete")}
                              >
                                <Icon name="x" size={17} />
                                <span class="action-label">{t("inbounds.deleteShort")}</span>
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
            onClose={() => setSelectedAction(null)}
            onExecuted={() => void load()}
          />
        )}
      </Show>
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
