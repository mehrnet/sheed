import { createEffect, createMemo, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, getSubscription, runAction } from "../api";
import type {
  ActionSpec,
  InboundSummary,
  Job,
  Manifest,
  NodeSummary,
  OutboundSummary,
  PackageGrant,
  PackageSnapshot,
  PackageSummary,
  SubscriptionAccess,
  SubscriptionChannels,
  SubscriptionSnapshot,
  SubscriptionSummary,
} from "../types";
import { Icon, actionIcon } from "./Icon";
import { ActionModal } from "./ActionModal";
import { Menu } from "./Menu";
import { InfoHint } from "./InfoHint";
import { balanceHintDetails, packageHintDetails, remainingHintDetails, devicesHintDetails, assignmentHintDetails } from "../hints";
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
  assignments: string[];
}

interface GrantGroup {
  key: string;
  name: string;
  grants: PackageGrant[];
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
  const [grants, setGrants] = createSignal<PackageGrant[]>([]);
  const [catalog, setCatalog] = createSignal<PackageSummary[]>([]);
  const [grantsError, setGrantsError] = createSignal<string | null>(null);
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
  const snapshot = () => data()?.snapshot;
  const assigned = () => data()?.assignments ?? [];
  const activePackageId = () => data()?.summary.active_package_id ?? null;
  const canonicalGrant = createMemo(() => {
    const candidates = grants().filter((grant) => !grant.revoked);
    candidates.sort(
      (left, right) =>
        left.created_at - right.created_at || left.grant_id.localeCompare(right.grant_id),
    );
    return candidates[0] ?? grants()[0];
  });
  const subscriptionUrl = () =>
    canonicalUrl() || canonicalGrant()?.subscription_url || "";
  const activeGrants = createMemo(() => grants().filter((grant) => !grant.revoked));
  const grantGroups = createMemo<GrantGroup[]>(() => {
    const groups = new Map<string, GrantGroup>();
    for (const grant of activeGrants()) {
      const item = catalog().find((candidate) => candidate.package_id === grant.package_id);
      const name = item?.name ?? grant.package_id;
      const group = groups.get(name) ?? { key: name, name, grants: [] };
      group.grants.push(grant);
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

  async function loadGrants() {
    setGrantsError(null);
    try {
      const [granted, packages, inbounds, outbounds] = await Promise.all([
        runAction<SubscriptionAccess>("subscriptions.access", {
          subscription_id: channelId(),
        }),
        runAction<{ packages: PackageSummary[] }>("packages.list", {}),
        runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {}),
        runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {}),
      ]);
      setAccess(granted);
      setGrants(granted.grants);
      setCatalog(packages.packages);
      setCatalogInbounds(inbounds.inbounds);
      setCatalogOutbounds(outbounds.outbounds);
    } catch (cause) {
      setGrantsError(errorMessage(cause));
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
    setGrants([]);
    void load(true);
    void loadGrants();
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
    setGrantsError(null);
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
      await loadGrants();
    } catch (cause) {
      setGrantsError(errorMessage(cause));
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
    void loadGrants();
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
        void loadGrants();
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
                          {num(channel.grants.filter((grant) => !grant.revoked).length)}{" "}
                          {channel.grants.filter((grant) => !grant.revoked).length === 1
                            ? t("subscription.quota")
                            : t("subscription.quotas")}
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
                  <div class="detail-stat-value">{bytes(detail().summary.remaining_bytes)}</div>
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
                  <div class="stat-detail">{t("subscription.deviceLimit")}: {detail().snapshot.packages.find((pkg) => !pkg.burned && !pkg.exhausted)?.terms.device_limit || t("subscription.unlimited")}</div>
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
                    <h3 class="title-with-info">
                      {t("subscription.grants")}
                      <InfoHint
                        title={t("grants.infoTitle")}
                        info={t("grants.info")}
                        class="table-info-button"
                      />
                    </h3>
                    <p class="muted">
                      {num(activeGrants().length)} {t("common.grants")}
                    </p>
                  </div>
                  <Menu
                    label={t("subscription.grantPackage")}
                    icon="plus"
                    title={t("subscription.grantPackage")}
                  >
                    <For each={catalog().filter((item) => item.enabled)}>
                      {(item) => (
                        <button
                          class="menu-item"
                          onClick={() =>
                            openAction(action("subscriptions.grant_package"), {
                              package_id: item.package_id,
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

                <Show when={grantsError()}>
                  <div class="inline-error">{grantsError()}</div>
                </Show>
                <Show when={subscriptionUrl()}>
                  <div class="grant-url-block">
                    <div class="grant-copy">
                      <strong>{t("subscription.subscriptionUrl")}</strong>
                      <span class="mono small grant-url">
                        {subscriptionUrl()}
                      </span>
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
                        onClick={() =>
                          void copyText(`${subscriptionUrl()}?format=links`)
                        }
                        title={t("subscription.copyLinks")}
                        aria-label={t("subscription.copyLinks")}
                      >
                        <Icon name="link" size={14} />
                      </button>
                      <button
                        class="icon-button"
                        onClick={() =>
                          void copyText(`${subscriptionUrl()}?format=wireguard`)
                        }
                        title={t("subscription.copyWireguard")}
                        aria-label={t("subscription.copyWireguard")}
                      >
                        <Icon name="shield" size={14} />
                      </button>
                      <button
                        class="icon-button"
                        onClick={() =>
                          void copyText(`${subscriptionUrl()}?format=openvpn`)
                        }
                        title={t("subscription.copyOpenvpn")}
                        aria-label={t("subscription.copyOpenvpn")}
                      >
                        <Icon name="globe" size={14} />
                      </button>
                    </div>
                  </div>
                </Show>
                <Show
                  when={grants().length > 0}
                  fallback={<p class="muted">{t("subscription.noGrants")}</p>}
                >
                  <div class="grant-groups">
                    <For each={grantGroups()}>
                      {(group) => (
                        <div class="grant-group">
                          <div class="grant-group-head">
                            <strong>{group.name}</strong>
                            <span class="subtle small">
                              {num(group.grants.length)}{" "}
                              {group.grants.length === 1
                                ? t("subscription.quota")
                                : t("subscription.quotas")}
                            </span>
                          </div>
                          <div class="grant-list">
                            <For each={group.grants}>
                              {(grant) => {
                                const billing = () => grantBilling(snapshot(), grant);
                                const state = () =>
                                  grantState(grant, billing(), activePackageId());
                                return (
                                  <div
                                    class={`grant-card ${grant.revoked ? "revoked" : ""} ${billing()?.activated_at === 0 ? "queued" : ""}`}
                                  >
                                    <div class="grant-copy">
                                      <div class="grant-title">
                                        <strong>{grantPlan(catalog(), grant)}</strong>
                                        <span class={`grant-badge ${state().tone}`}>
                                          {state().label}
                                        </span>
                                      </div>
                                      <span class="mono subtle">{grant.grant_id}</span>
                                      <span class="small">
                                        {grantQuota(billing())}
                                        <span class="dot-sep">·</span>
                                        {grantExpiry(billing())}
                                      </span>
                                    </div>
                                    <div class="row-actions">
                                      <Show when={!grant.revoked}>
                                        <button
                                          class="icon-button danger-hover"
                                          onClick={() =>
                                            openAction(
                                              action("subscriptions.revoke_grant"),
                                              { grant_id: grant.grant_id },
                                            )
                                          }
                                          title={t("subscription.revokeGrant")}
                                          aria-label={t("subscription.revokeGrant")}
                                        >
                                          <Icon name="shield-off" size={15} />
                                        </button>
                                      </Show>
                                    </div>
                                  </div>
                                );
                              }}
                            </For>
                          </div>
                        </div>
                      )}
                    </For>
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
                        details={packageHintDetails()}
                        class="table-info-button"
                      />
                    </h3>
                    <p class="muted">{num(detail().snapshot.packages.length)} {t("common.packages")}</p>
                  </div>
                  <Menu label={t("subscription.addPackage")} icon="plus" title={t("subscription.addPackage")}>
                    <button class="menu-item" onClick={() => openAction(action("subscriptions.activate_quota"))}>
                      <Icon name="package-plus" size={15} />
                      {tOr("actions.subscriptions.activate_quota.title", "Activate quota package")}
                    </button>
                    <button class="menu-item" onClick={() => openAction(action("subscriptions.activate_roaming"))}>
                      <Icon name="globe" size={15} />
                      {tOr("actions.subscriptions.activate_roaming.title", "Activate roaming pass")}
                    </button>
                  </Menu>
                </div>

                <Show when={detail().snapshot.packages.length > 0} fallback={<p class="muted">{t("subscription.noPackages")}</p>}>
                  <div class="package-list">
                    <For each={detail().snapshot.packages}>
                      {(pkg) => (
                        <PackageCard
                          pkg={pkg}
                          active={pkg.id === activePackageId()}
                          onBurn={() =>
                            openAction(action("subscriptions.burn"), {
                              package_id: pkg.id,
                            })
                          }
                        />
                      )}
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

function PackageCard(props: { pkg: PackageSnapshot; active: boolean; onBurn: () => void }) {
  const amount = () => {
    const value = props.pkg.terms.amount;
    if ("Quota" in value) return `${num(value.Quota.gb)} GiB`;
    return `${num(value.Roaming.centi_per_gb)} centi/GiB`;
  };
  const queued = () => props.pkg.activated_at === 0;
  const icon = () => ("Quota" in props.pkg.terms.amount ? "package" : "globe");
  return (
    <div
      class={`package-card ${props.pkg.burned || props.pkg.exhausted ? "spent" : ""} ${queued() ? "queued" : ""}`}
    >
      <span class="package-icon"><Icon name={icon()} size={18} /></span>
      <div class="package-copy">
        <strong>{amount()}</strong>
        <span>
          {queued()
            ? t("subscription.startsWhenActive")
            : `${t("subscription.expires")}: ${dateTime(props.pkg.expires_at)}`}
          <span class="dot-sep">·</span>
          {t("subscription.priority")}: {props.pkg.terms.priority}
        </span>
        <span>
          {t("subscription.remaining")}: {bytes(props.pkg.remaining_bytes)}
          <span class="dot-sep">·</span>
          {t("subscription.deviceLimit")}: {props.pkg.terms.device_limit || t("subscription.unlimited")}
        </span>
      </div>
      <div class="package-state">
        <Show when={props.pkg.burned}><span class="package-state-text danger">{t("subscription.burned")}</span></Show>
        <Show when={props.pkg.exhausted}><span class="package-state-text">{t("subscription.exhausted")}</span></Show>
        <Show when={!props.pkg.burned && !props.pkg.exhausted && props.active}>
          <span class="grant-badge ok">{t("subscription.active")}</span>
        </Show>
        <Show when={!props.pkg.burned && !props.pkg.exhausted && queued() && !props.active}>
          <span class="grant-badge muted">{t("subscription.queued")}</span>
        </Show>
        <Show when={props.pkg.terms.burnable && !props.pkg.burned && !props.pkg.exhausted}>
          <Menu title={t("subscription.burn")}>
            <button class="menu-item danger" onClick={props.onBurn}>
              <Icon name="flame" size={15} /> {t("subscription.burn")}
            </button>
          </Menu>
        </Show>
      </div>
    </div>
  );
}

function shortId(value: string): string {
  return value.length > 12 ? `${value.slice(0, 8)}…${value.slice(-3)}` : value;
}

function packagePlan(pkg: PackageSummary): string {
  const quota = pkg.quota_gb > 0 ? `${pkg.quota_gb} GB` : "Access only";
  const days = pkg.duration_h > 0 ? Math.round(pkg.duration_h / 24) : 0;
  const duration = days > 0 ? `${days} days` : "no expiry";
  return `${quota} · ${duration}`;
}

function grantPlan(catalog: PackageSummary[], grant: PackageGrant): string {
  const pkg = catalog.find((item) => item.package_id === grant.package_id);
  return pkg?.description || (pkg ? packagePlan(pkg) : grant.package_id);
}

function grantBilling(
  snapshot: SubscriptionSnapshot | undefined,
  grant: PackageGrant,
): PackageSnapshot | undefined {
  if (grant.billing_package_id === null) return undefined;
  return snapshot?.packages.find((pkg) => pkg.id === grant.billing_package_id);
}

function grantState(
  grant: PackageGrant,
  billing: PackageSnapshot | undefined,
  activePackageId: number | null,
): { label: string; tone: string } {
  if (grant.revoked) return { label: t("subscription.revoked"), tone: "danger" };
  if (!billing) return { label: t("subscription.active"), tone: "ok" };
  if (billing.burned) return { label: t("subscription.burned"), tone: "danger" };
  if (billing.exhausted) return { label: t("subscription.exhausted"), tone: "muted" };
  if (billing.id === activePackageId) return { label: t("subscription.active"), tone: "ok" };
  if (billing.activated_at === 0) {
    return { label: t("subscription.queued"), tone: "muted" };
  }
  return { label: t("subscription.paused"), tone: "muted" };
}

function grantExpiry(billing: PackageSnapshot | undefined): string {
  if (!billing) return "—";
  if (billing.activated_at === 0) return t("subscription.startsWhenActive");
  return dateTime(billing.expires_at);
}

function grantQuota(billing: PackageSnapshot | undefined): string {
  if (!billing) return "—";
  const amount = billing.terms.amount;
  if (!("Quota" in amount)) return bytes(billing.remaining_bytes);
  const total = amount.Quota.gb * 1024 ** 3;
  return `${bytes(billing.remaining_bytes)} / ${bytes(total)}`;
}
