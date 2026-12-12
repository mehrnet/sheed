import { createEffect, createMemo, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, getSubscription, runAction } from "../api";
import type {
  ActionSpec,
  InboundSummary,
  Job,
  Manifest,
  NodeSummary,
  OutboundSummary,
  PackageSummary,
  QuotaSnapshot,
  SubscriptionAccess,
  SubscriptionChannels,
  SubscriptionSnapshot,
  SubscriptionSummary,
  UserTemplateSummary,
} from "../types";
import { Icon, actionIcon } from "./Icon";
import { ActionModal } from "./ActionModal";
import { Menu } from "./Menu";
import { InfoHint } from "./InfoHint";
import { balanceHintDetails, remainingHintDetails, devicesHintDetails, assignmentHintDetails } from "../hints";
import { ErrorPanel, Loading, bytes, centi } from "./ui";
import { JsonView } from "./JsonView";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";
import { copyText } from "../clipboard";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

interface Detail {
  subscription_id: number;
  name: string | null;
  control_version: number;
  snapshot: SubscriptionSnapshot;
  summary: SubscriptionSummary;
  packages: PackageSummary[];
  quota_packages: Record<string, string>;
  assignments: string[];
}

interface PackageGroup {
  key: string;
  name: string;
  packages: PackageSummary[];
}

interface SubscriptionDevice {
  subscription_id: number;
  hwid: string;
  device_os: string;
  ver_os: string;
  device_model: string;
  user_agent: string;
  first_seen_at: number;
  last_seen_at: number;
}

export function SubscriptionModal(props: {
  id: number;
  refresh: number;
  manifest: Manifest;
  onClose: () => void;
  onExecuted: () => void;
}) {
  const [data, setData] = createSignal<Detail | null>(null);
  const [nodes, setNodes] = createSignal<NodeSummary[]>([]);
  const [error, setError] = createSignal<string | null>(null);
  const [nodesError, setNodesError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [selectedNodes, setSelectedNodes] = createSignal<string[]>([]);
  const [nodesDirty, setNodesDirty] = createSignal(false);
  const [assignmentBusy, setAssignmentBusy] = createSignal(false);
  const [assignmentError, setAssignmentError] = createSignal<string | null>(null);
  const [pendingJob, setPendingJob] = createSignal<number | null>(null);
  const [access, setAccess] = createSignal<SubscriptionAccess | null>(null);
  const [catalogInbounds, setCatalogInbounds] = createSignal<InboundSummary[]>([]);
  const [catalogOutbounds, setCatalogOutbounds] = createSignal<OutboundSummary[]>([]);
  const [packages, setPackages] = createSignal<PackageSummary[]>([]);
  const [devices, setDevices] = createSignal<SubscriptionDevice[]>([]);
  const [catalog, setCatalog] = createSignal<UserTemplateSummary[]>([]);
  const [accessError, setAccessError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [actionInitial, setActionInitial] = createSignal<Record<string, unknown>>({});
  const [actionUndo, setActionUndo] = createSignal<
    { label?: string; run: () => Promise<void> | void } | undefined
  >();
  const [selectedChannel, setSelectedChannel] = createSignal(props.id);
  const [channels, setChannels] = createSignal<SubscriptionChannels["channels"]>([]);
  const [canonicalUrl, setCanonicalUrl] = createSignal("");
  const [userId, setUserId] = createSignal<number | null>(null);
  const channelId = () => selectedChannel();

  const action = (id: string) => props.manifest.actions.find((candidate) => candidate.id === id);
  const advancedActions = () =>
    [
      "subscriptions.activate_roaming",
      "subscriptions.assign",
      "subscriptions.unassign",
      "subscriptions.set_user",
      "subscriptions.rotate_package_token",
      "subscriptions.set_access",
    ].flatMap((id) => {
      const candidate = action(id);
      return candidate ? [candidate] : [];
    });
  const snapshot = () => data()?.snapshot;
  const assigned = () => data()?.assignments ?? [];
  const activeQuotaId = () => data()?.summary.active_quota_id ?? null;
  const canonicalPackage = createMemo(() => {
    const candidates = packages().filter((pkg) => !pkg.revoked);
    candidates.sort(
      (left, right) =>
        left.created_at - right.created_at || left.package_id.localeCompare(right.package_id),
    );
    return candidates[0] ?? packages()[0];
  });
  const subscriptionUrl = () => {
    const value = canonicalUrl() || canonicalPackage()?.subscription_url || "";
    if (!value) return "";
    if (/^https?:\/\//i.test(value)) return value;
    try {
      return new URL(value, window.location.origin).toString();
    } catch {
      return value;
    }
  };
  const activePackages = createMemo(() => packages().filter((pkg) => !pkg.revoked));
  const packageGroups = createMemo<PackageGroup[]>(() => {
    const groups = new Map<string, PackageGroup>();
    for (const pkg of activePackages()) {
      const name = pkg.name;
      const group = groups.get(name) ?? { key: name, name, packages: [] };
      group.packages.push(pkg);
      groups.set(name, group);
    }
    return [...groups.values()];
  });
  const hasChanges = createMemo(() => {
    const current = [...assigned()].sort().join(",");
    const next = [...selectedNodes()].sort().join(",");
    return current !== next;
  });
  const nodeLabel = () => {
    const selected = selectedNodes();
    if (selected.length === 0) return t("subscription.selectNodes");
    if (selected.length === 1) return shortId(selected[0]);
    return t("subscription.nodesSelected", { count: num(selected.length) });
  };

  async function load(initialLoad = false) {
    if (initialLoad) {
      setLoading(true);
      setData(null);
    }
    setError(null);
    try {
      const detail = await getSubscription(channelId());
      setData(detail);
      if (!nodesDirty()) setSelectedNodes(detail.assignments);
    } catch (cause) {
      setError(errorMessage(cause));
      if (initialLoad) setData(null);
    } finally {
      if (initialLoad) setLoading(false);
    }
  }

  async function loadAccess() {
    setAccessError(null);
    try {
      const [access, templates, inbounds, outbounds, deviceList] = await Promise.all([
        runAction<SubscriptionAccess>("subscriptions.access", {
          subscription_id: channelId(),
        }),
        runAction<{ templates: UserTemplateSummary[] }>("user_templates.list", {}),
        runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {}),
        runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {}),
        runAction<{ devices: SubscriptionDevice[] }>("subscriptions.devices", {
          subscription_id: channelId(),
        }),
      ]);
      setAccess(access);
      setPackages(access.packages);
      setCatalog(templates.templates);
      setCatalogInbounds(inbounds.inbounds);
      setCatalogOutbounds(outbounds.outbounds);
      setDevices(deviceList.devices);
    } catch (cause) {
      setAccessError(errorMessage(cause));
    }
  }

  async function loadChannels() {
    try {
      const response = await runAction<SubscriptionChannels>(
        "subscriptions.channels",
        { subscription_id: props.id },
      );
      setChannels(response.channels);
      setCanonicalUrl(response.canonical_url);
      setUserId(response.user_id);
    } catch {
      // Older panels may not expose this action; keep the modal usable.
    }
  }

  function selectChannel(id: number) {
    if (id === selectedChannel()) return;
    setNodesDirty(false);
    setSelectedChannel(id);
    setData(null);
    setPackages([]);
    setDevices([]);
    void load(true);
    void loadAccess();
  }

  const defaultOutbound = () =>
    access()?.routes.find((route) => route.inbound_id === null)?.outbound_id ?? "";
  const inboundOutbound = (inboundId: string) =>
    access()?.routes.find((route) => route.inbound_id === inboundId)?.outbound_id ?? "";
  const outboundName = (outboundId: string) =>
    catalogOutbounds().find((outbound) => outbound.outbound_id === outboundId)?.name ??
    outboundId;
  const inboundName = (inboundId: string) =>
    catalogInbounds().find((inbound) => inbound.inbound_id === inboundId)?.name ?? inboundId;

  async function setRoute(inboundId: string | null, outboundId: string) {
    setAccessError(null);
    try {
      if (outboundId === "") {
        await runAction("subscriptions.clear_route", {
          subscription_id: channelId(),
          ...(inboundId ? { inbound_id: inboundId } : {}),
        });
      } else {
        await runAction("subscriptions.set_route", {
          subscription_id: channelId(),
          outbound_id: outboundId,
          ...(inboundId ? { inbound_id: inboundId } : {}),
        });
      }
      await loadAccess();
    } catch (cause) {
      setAccessError(errorMessage(cause));
    }
  }

  async function loadNodes() {
    setNodesError(null);
    try {
      const response = await runAction<{ nodes: NodeSummary[] }>("nodes.list", {});
      setNodes(response.nodes);
    } catch (cause) {
      setNodesError(errorMessage(cause));
    }
  }

  function toggleNode(nodeId: string) {
    setNodesDirty(true);
    setSelectedNodes((current) =>
      current.includes(nodeId)
        ? current.filter((id) => id !== nodeId)
        : [...current, nodeId],
    );
  }

  async function waitForJob(jobId: number): Promise<Job | null> {
    for (let attempt = 0; attempt < 40; attempt += 1) {
      const response = await runAction<{ job: Job }>("jobs.get", { job_id: jobId });
      if (response.job.status !== "pending") return response.job;
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    return null;
  }

  async function applyAssignments(nodeIds: string[], previous: string[], showUndo: boolean) {
    setAssignmentBusy(true);
    setAssignmentError(null);
    try {
      const response = await runAction<{ job: Job }>(
        "subscriptions.set_assignments",
        {
          subscription_id: channelId(),
          node_ids: nodeIds,
        },
      );
      setPendingJob(response.job.job_id);
      const job = await waitForJob(response.job.job_id);
      if (job?.status === "failed") {
        throw new Error(job.error ?? t("result.assignmentFailed"));
      }
      setNodesDirty(false);
      props.onExecuted();
      await load(false);
      if (job === null) {
        showToast(t("result.assignmentQueued", { id: String(response.job.job_id) }), {
          duration: 4_000,
        });
        return;
      }
      showToast(t("result.assignmentSaved", { count: num(nodeIds.length) }), {
        actionLabel: showUndo ? t("common.undo") : undefined,
        duration: showUndo ? 5_000 : 2_500,
        onAction: showUndo
          ? async () => {
              await applyAssignments(previous, nodeIds, false);
            }
          : undefined,
      });
    } catch (cause) {
      setAssignmentError(errorMessage(cause));
    } finally {
      setAssignmentBusy(false);
      setPendingJob(null);
    }
  }

  async function saveAssignments() {
    const previous = assigned();
    await applyAssignments(selectedNodes(), previous, true);
  }

  function openAction(
    current: ActionSpec | undefined,
    extra: Record<string, unknown> = {},
    undo?: { label?: string; run: () => Promise<void> | void },
  ) {
    if (!current) return;
    setActionInitial({ subscription_id: channelId(), ...extra });
    setActionUndo(undo);
    setSelectedAction(current);
  }

  const modalId = newModalId("subscription");

  onMount(() => {
    void load(true);
    void loadNodes();
    void loadAccess();
    void loadChannels();
    const unregister = registerModal(modalId);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(modalId)) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
  });

  createEffect(
    on(
      () => props.refresh,
      () => {
        void load(false);
        void loadAccess();
      },
      { defer: true },
    ),
  );

  return (
    <>
    <div
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(modalId), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal detail-modal" role="dialog" aria-modal="true">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="package" size={22} /></span>
          <div class="modal-bar-copy">
            <h2>{t("subscription.title")} #{userId() ?? props.id}{data()?.name ? ` · ${data()!.name}` : ""}</h2>
            <p>{t("subscription.snapshotSubtitle")}</p>
          </div>
          <div class="modal-bar-actions">
            <Show when={advancedActions().length > 0}>
              <Menu title={t("common.moreActions")}>
                <For each={advancedActions()}>
                  {(item) => (
                    <button class="menu-item" onClick={() => openAction(item)}>
                      <Icon name={actionIcon(item.id)} size={15} />
                      {tOr(`actions.${item.id}.title`, item.title)}
                    </button>
                  )}
                </For>
              </Menu>
            </Show>
            <button
              class="icon-button"
              onClick={() => void load(false)}
              aria-label={t("common.refresh")}
              title={t("common.refresh")}
            >
              <Icon name="refresh" size={17} />
            </button>
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
        <Show when={error()}>
          <ErrorPanel message={error()!} retry={() => void load(true)} />
        </Show>
        <Show when={loading()}>
          <Loading label={t("subscription.loading")} rows={4} />
        </Show>

        <Show when={!loading() && data()}>
          {(detail) => (
            <>
              <Show when={channels().length > 1}>
                <div class="channel-tabs">
                  <For each={channels()}>
                    {(channel) => (
                      <button
                        type="button"
                        class={`channel-tab ${channel.subscription_id === selectedChannel() ? "active" : ""}`}
                        onClick={() => selectChannel(channel.subscription_id)}
                      >
                        <span>
                          {channel.name ?? `Channel #${channel.subscription_id}`}
                        </span>
                        <span class="subtle small">
                          {num(channel.packages)} {t("common.packages")}
                          {" · "}
                          {num(channel.quotas)} {t("common.quotas")}
                        </span>
                      </button>
                    )}
                  </For>
                </div>
              </Show>
              <div class="detail-stat-grid">
                <div class="detail-stat">
                  <div class="detail-stat-top">
                    <span class="detail-stat-icon"><Icon name="wallet" size={18} /></span>
                    <Menu title={t("subscription.increaseBalance")}>
                      <button class="menu-item" onClick={() => openAction(action("subscriptions.credit"))}>
                        <Icon name="plus" size={15} /> {t("subscription.increaseBalance")}
                      </button>
                      <button class="menu-item" onClick={() => openAction(action("subscriptions.debit"))}>
                        <Icon name="minus" size={15} /> {t("subscription.decreaseBalance")}
                      </button>
                    </Menu>
                  </div>
                  <div class="stat-label title-with-info">
                    {t("subscription.balance")}
                    <InfoHint
                      title={t("balance.infoTitle")}
                      info={t("balance.info")}
                      details={balanceHintDetails()}
                      class="table-info-button"
                    />
                  </div>
                  <div class="detail-stat-value">
                    {centi(detail().summary.balance_centi)}
                    <span class="currency">{t("subscription.currency")}</span>
                  </div>
                  <div class="stat-detail">{t("subscription.balanceUnit")}</div>
                </div>

                <div class="detail-stat">
                  <span class="detail-stat-icon"><Icon name="activity" size={18} /></span>
                  <div class="stat-label title-with-info">
                    {t("subscription.remaining")}
                    <InfoHint
                      title={t("remaining.infoTitle")}
                      info={t("remaining.info")}
                      details={remainingHintDetails()}
                      class="table-info-button"
                    />
                  </div>
                  <div class="detail-stat-value">{bytes(detail().summary.net_remaining_bytes ?? detail().summary.remaining_bytes)}</div>
                  <div class="stat-detail">{num(detail().summary.packages)} {t("subscription.remainingUnit")}</div>
                </div>

                <div class="detail-stat">
                  <div class="detail-stat-top">
                    <span class="detail-stat-icon"><Icon name="devices" size={18} /></span>
                    <Menu title={t("subscription.setDevices")}>
                      <button
                        class="menu-item"
                        onClick={() => {
                          const previous = detail().snapshot.active_devices;
                          openAction(
                            action("subscriptions.set_devices"),
                            {},
                            {
                              label: t("common.undo"),
                              run: async () => {
                                await runAction("subscriptions.set_devices", {
                                  subscription_id: channelId(),
                                  devices: previous,
                                });
                              },
                            },
                          );
                        }}
                      >
                        <Icon name="devices" size={15} /> {t("subscription.setDevices")}
                      </button>
                    </Menu>
                  </div>
                  <div class="stat-label title-with-info">
                    {t("subscription.activeDevices")}
                    <InfoHint
                      title={t("devices.infoTitle")}
                      info={t("devices.info")}
                      details={devicesHintDetails()}
                      class="table-info-button"
                    />
                  </div>
                  <div class="detail-stat-value">{num(detail().snapshot.active_devices)}</div>
                  <div class="stat-detail">{t("subscription.deviceLimit")}: {detail().snapshot.quotas.find((quota) => !quota.burned && !quota.exhausted)?.terms.device_limit || t("subscription.unlimited")}</div>
                </div>

                <div class="detail-stat">
                  <span class="detail-stat-icon"><Icon name="clock" size={18} /></span>
                  <div class="stat-label">{t("subscription.lastEvent")}</div>
                  <div class="detail-stat-value small">{dateTime(detail().summary.last_event_at)}</div>
                  <div class="stat-detail">{t("subscription.ledgerTime")}</div>
                </div>
              </div>

              <section class="assignment-card">
                <div class="assignment-head">
                  <div>
                    <h3 class="title-with-info">
                      {t("subscription.assignedNodes")}
                      <InfoHint
                        title={t("assignment.infoTitle")}
                        info={t("assignment.info")}
                        details={assignmentHintDetails()}
                        class="table-info-button"
                      />
                    </h3>
                    <p class="muted">
                      <Show
                        when={pendingJob()}
                        fallback={
                          selectedNodes().length === 1
                            ? t("subscription.nodeSelected", { count: num(1) })
                            : selectedNodes().length > 1
                              ? t("subscription.nodesSelected", {
                                  count: num(selectedNodes().length),
                                })
                              : t("subscription.noAssignment")
                        }
                      >
                        {(jobId) => (
                          <span class="muted">
                            {t("subscription.assignmentPending", { id: String(jobId()) })}
                          </span>
                        )}
                      </Show>
                    </p>
                  </div>
                  <div class="assignment-controls">
                    <Menu label={nodeLabel()} icon="server" title={t("subscription.selectNodes")}>
                      <Show when={nodes().length > 0} fallback={<div class="menu-empty">{t("subscription.noNodes")}</div>}>
                        <For each={nodes()}>
                          {(node) => (
                            <label
                              class={`menu-item menu-check ${selectedNodes().includes(node.node_id) ? "selected" : ""}`}
                            >
                              <input
                                type="checkbox"
                                checked={selectedNodes().includes(node.node_id)}
                                disabled={node.revoked && !selectedNodes().includes(node.node_id)}
                                onChange={() => toggleNode(node.node_id)}
                              />
                              <Icon name="server" size={15} />
                              <span class="mono">{shortId(node.node_id)}</span>
                              <span class={`node-status ${node.revoked ? "bad" : "ok"}`}>
                                {node.revoked ? t("nodes.revoked") : t("nodes.active")}
                              </span>
                            </label>
                          )}
                        </For>
                      </Show>
                    </Menu>
                    <button
                      class="primary compact tick-button"
                      disabled={!hasChanges() || assignmentBusy()}
                      onClick={() => void saveAssignments()}
                      aria-label={t("subscription.saveAssignment")}
                      title={t("subscription.saveAssignment")}
                    >
                      <Show when={assignmentBusy()} fallback={<Icon name="check" size={16} />}>
                        <span class="spinner" />
                      </Show>
                    </button>
                  </div>
                </div>
                <Show when={assignmentError()}>
                  <div class="inline-error">{assignmentError()}</div>
                </Show>
                <Show when={nodesError()}>
                  <div class="inline-error">{nodesError()}</div>
                </Show>
              </section>

              <section class="packages-section">
                <div class="packages-head">
                  <div>
                    <h3 class="title-with-info">
                      {t("subscription.routing")}
                      <InfoHint
                        title={t("routing.infoTitle")}
                        info={t("routing.info")}
                        class="table-info-button"
                      />
                    </h3>
                    <p class="muted">{t("subscription.routeHint")}</p>
                  </div>
                </div>
                <Show
                  when={(access()?.outbound_ids.length ?? 0) > 0}
                  fallback={<p class="muted">{t("subscription.noOutbounds")}</p>}
                >
                  <div class="route-list">
                    <label class="route-row">
                      <span class="strong">{t("subscription.defaultRoute")}</span>
                      <select
                        value={defaultOutbound()}
                        onChange={(event) => void setRoute(null, event.currentTarget.value)}
                      >
                        <option value="">{t("subscription.blackhole")}</option>
                        <For each={access()?.outbound_ids ?? []}>
                          {(outboundId) => (
                            <option value={outboundId}>{outboundName(outboundId)}</option>
                          )}
                        </For>
                      </select>
                    </label>
                    <For each={access()?.inbound_ids ?? []}>
                      {(inboundId) => (
                        <label class="route-row">
                          <span>{inboundName(inboundId)}</span>
                          <select
                            value={inboundOutbound(inboundId)}
                            onChange={(event) =>
                              void setRoute(inboundId, event.currentTarget.value)
                            }
                          >
                            <option value="">{t("subscription.useDefault")}</option>
                            <For each={access()?.outbound_ids ?? []}>
                              {(outboundId) => (
                                <option value={outboundId}>{outboundName(outboundId)}</option>
                              )}
                            </For>
                          </select>
                        </label>
                      )}
                    </For>
                  </div>
                </Show>
              </section>

              <section class="packages-section">
                <div class="packages-head">
                  <div>
                    <h3>{t("subscription.devices")}</h3>
                    <p class="muted">
                      {num(devices().length)} {t("subscription.devicesSeen")}
                    </p>
                  </div>
                </div>
                <Show
                  when={devices().length > 0}
                  fallback={<p class="muted">{t("subscription.noDevices")}</p>}
                >
                  <div class="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>{t("subscription.device")}</th>
                          <th>{t("subscription.deviceHwid")}</th>
                          <th>{t("subscription.deviceUserAgent")}</th>
                          <th>{t("subscription.deviceLastSeen")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={devices()}>
                          {(device) => (
                            <tr>
                              <td>
                                <strong>
                                  {device.device_model ||
                                    device.device_os ||
                                    t("subscription.unknownDevice")}
                                </strong>
                                <span class="muted small">
                                  {[device.device_os, device.ver_os].filter(Boolean).join(" ")}
                                </span>
                              </td>
                              <td class="mono small">{device.hwid}</td>
                              <td class="muted small">{device.user_agent || "—"}</td>
                              <td class="small">{dateTime(device.last_seen_at)}</td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </div>
                </Show>
              </section>

              <section class="packages-section">
                <div class="packages-head">
                  <div>
                    <h3 class="title-with-info">
                      {t("subscription.packages")}
                      <InfoHint
                        title={t("packages.infoTitle")}
                        info={t("packages.info")}
                        class="table-info-button"
                      />
                    </h3>
                    <p class="muted">
                      {num(activePackages().length)} {t("common.packages")}
                    </p>
                  </div>
                  <Menu
                    label={t("subscription.addPackage")}
                    icon="plus"
                    title={t("subscription.addPackage")}
                  >
                    <For each={catalog().filter((item) => item.enabled)}>
                      {(item) => (
                        <button
                          class="menu-item"
                          onClick={() =>
                            openAction(action("subscriptions.add_package"), {
                              template_id: item.template_id,
                            })
                          }
                        >
                          <Icon name="package-plus" size={15} />
                          <span>
                            {item.name}
                            <span class="subtle small"> {packagePlan(item)}</span>
                          </span>
                        </button>
                      )}
                    </For>
                  </Menu>
                </div>

                <Show when={accessError()}>
                  <div class="inline-error">{accessError()}</div>
                </Show>
                <Show when={subscriptionUrl()}>
                  <div class="grant-url-block">
                    <div class="grant-copy">
                      <strong>{t("subscription.subscriptionUrl")}</strong>
                      <span class="mono small grant-url">{subscriptionUrl()}</span>
                    </div>
                    <div class="row-actions">
                      <button
                        class="icon-button"
                        onClick={() => void copyText(subscriptionUrl())}
                        title={t("common.copy")}
                        aria-label={t("common.copy")}
                      >
                        <Icon name="copy" size={14} />
                      </button>
                      <button
                        class="icon-button"
                        onClick={() => void copyText(`${subscriptionUrl()}?format=base64`)}
                        title={t("subscription.copyLinks")}
                        aria-label={t("subscription.copyLinks")}
                      >
                        <Icon name="link" size={14} />
                      </button>
                    </div>
                  </div>
                </Show>

                <Show
                  when={(detail().packages ?? []).length > 0}
                  fallback={<p class="muted">{t("subscription.noPackages")}</p>}
                >
                  <div class="grant-groups">
                    <For each={detail().packages}>
                      {(pkg, index) => {
                        const quotas = () =>
                          packageQuotas(
                            pkg,
                            index(),
                            detail().packages,
                            snapshot()?.quotas ?? [],
                            detail().quota_packages ?? {},
                          );
                        return (
                          <div class={`package-block ${pkg.revoked ? "revoked" : ""}`}>
                            <div class="grant-card">
                              <div class="grant-copy">
                                <div class="grant-title">
                                  <strong>{pkg.name}</strong>
                                  <span class="grant-badge muted">
                                    {num(pkg.inbound_ids.length)} in / {num(pkg.outbound_ids.length)} out
                                  </span>
                                </div>
                                <span class="mono subtle package-id">{pkg.package_id}</span>
                                <span class="small">
                                  {num(quotas().length)} {t("common.quotas")}
                                </span>
                              </div>
                              <div class="row-actions">
                                <Show when={!pkg.revoked}>
                                  <Menu label={t("subscription.addQuota")} icon="plus" title={t("subscription.addQuota")}>
                                    <button
                                      class="menu-item"
                                      onClick={() =>
                                        openAction(action("subscriptions.activate_quota"), {
                                          package_id: pkg.package_id,
                                        })
                                      }
                                    >
                                      <Icon name="package-plus" size={15} />
                                      {t("subscription.addQuota")}
                                    </button>
                                  </Menu>
                                </Show>
                                <Show when={!pkg.revoked}>
                                  <button
                                    class="icon-button danger-hover"
                                    onClick={() =>
                                      openAction(action("subscriptions.revoke_package"), {
                                        package_id: pkg.package_id,
                                      })
                                    }
                                    title={t("subscription.revokePackage")}
                                    aria-label={t("subscription.revokePackage")}
                                  >
                                    <Icon name="shield-off" size={15} />
                                  </button>
                                </Show>
                              </div>
                            </div>
                            <Show when={quotas().length > 0}>
                              <div class="grant-list">
                                <For each={quotas()}>
                                  {(quota) => {
                                    const state = quotaState(quota, activeQuotaId());
                                    return (
                                      <div class="grant-card">
                                        <div class="grant-copy">
                                          <div class="grant-title">
                                            <strong>Quota #{quota.id}</strong>
                                            <span class={`grant-badge ${state.tone}`}>
                                              {state.label}
                                            </span>
                                          </div>
                                          <span class="small">
                                            {quotaQuota(quota)}
                                            <span class="dot-sep">·</span>
                                            {quotaExpiry(quota)}
                                          </span>
                                        </div>
                                        <div class="row-actions">
                                          <Show when={!quota.burned && !quota.exhausted}>
                                            <button
                                              class="icon-button danger-hover"
                                              onClick={() =>
                                                openAction(action("subscriptions.burn_quota"), {
                                                  quota_id: quota.id,
                                                })
                                              }
                                              title={t("subscription.burnQuota")}
                                              aria-label={t("subscription.burnQuota")}
                                            >
                                              <Icon name="trash" size={15} />
                                            </button>
                                          </Show>
                                        </div>
                                      </div>
                                    );
                                  }}
                                </For>
                              </div>
                            </Show>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </Show>
              </section>

              <details class="advanced">
                <summary>{t("subscription.details")}</summary>
                <JsonView value={detail().snapshot} label={t("subscription.details")} />
              </details>
            </>
          )}
        </Show>
        </div>
      </div>
    </div>
    <Show when={selectedAction()}>
      {(current) => (
        <ActionModal
          action={current()}
          initial={actionInitial()}
          hideFields={["subscription_id"]}
          undo={actionUndo()}
          onClose={() => setSelectedAction(null)}
          onExecuted={() => {
            props.onExecuted();
            void load(false);
          }}
        />
      )}
    </Show>
    </>
  );
}

function shortId(value: string): string {
  return value.length > 12 ? `${value.slice(0, 8)}…${value.slice(-3)}` : value;
}

function packagePlan(pkg: UserTemplateSummary): string {
  const quota = pkg.quota_gb > 0 ? `${pkg.quota_gb} GB` : "Access only";
  const days = pkg.duration_h > 0 ? Math.round(pkg.duration_h / 24) : 0;
  const duration = days > 0 ? `${days} days` : "no expiry";
  return `${quota} · ${duration}`;
}

function packageQuotas(
  pkg: PackageSummary,
  index: number,
  packages: PackageSummary[],
  quotas: QuotaSnapshot[],
  mapping: Record<string, string>,
): QuotaSnapshot[] {
  const ids = new Set(pkg.quota_ids);
  const mapped = new Set(Object.keys(mapping).map(Number));
  const owner = Math.max(
    0,
    packages.findIndex((candidate) => !candidate.revoked),
  );
  return quotas.filter(
    (quota) => ids.has(quota.id) || (index === owner && !mapped.has(quota.id)),
  );
}

function quotaState(
  quota: QuotaSnapshot,
  activeQuotaId: number | null,
): { label: string; tone: string } {
  if (quota.burned) return { label: t("subscription.burned"), tone: "danger" };
  if (quota.exhausted) return { label: t("subscription.exhausted"), tone: "muted" };
  if (quota.id === activeQuotaId) return { label: t("subscription.active"), tone: "ok" };
  if (quota.activated_at === 0) {
    return { label: t("subscription.queued"), tone: "muted" };
  }
  return { label: t("subscription.paused"), tone: "muted" };
}

function quotaExpiry(quota: QuotaSnapshot): string {
  if (quota.activated_at === 0) return t("subscription.startsWhenActive");
  return dateTime(quota.expires_at);
}

function quotaQuota(quota: QuotaSnapshot): string {
  const amount = quota.terms.amount;
  const remaining = quota.net_remaining_bytes ?? quota.remaining_bytes;
  if (!("Quota" in amount)) return bytes(remaining);
  const total = amount.Quota.gb * 1024 ** 3;
  return `${bytes(remaining)} / ${bytes(total)}`;
}
