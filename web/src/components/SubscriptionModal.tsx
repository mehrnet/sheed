import { createEffect, createMemo, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, getSubscription, runAction } from "../api";
import type {
  ActionSpec,
  InboundSummary,
  Job,
  Manifest,
  NodeSummary,
  OutboundSummary,
  BillingMode,
  ProvisioningTemplateSummary,
  QuotaSnapshot,
  SubscriptionAccess,
  SubscriptionChannels,
  SubscriptionObservations,
  SubscriptionSnapshot,
  SubscriptionSummary,
} from "../types";
import { Icon, actionIcon } from "./Icon";
import { Menu } from "./Menu";
import { InfoHint } from "./InfoHint";
import { remainingHintDetails, assignmentHintDetails } from "../hints";
import { ErrorPanel, Loading, bytes } from "./ui";
import { ActionModalHost } from "./ActionPage";
import { JsonView } from "./JsonView";
import { createActionState } from "../actionPage";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";
import { copyText } from "../clipboard";
import { useModal } from "../modalStack";

interface Detail {
  subscription_id: number;
  user_id: number;
  name: string | null;
  billing_mode: BillingMode;
  control_version: number;
  snapshot: SubscriptionSnapshot;
  summary: SubscriptionSummary;
  access_group_id: string | null;
  subscription_url: string;
  inbound_ids: string[];
  outbound_ids: string[];
  assignments: string[];
  observations: SubscriptionObservations;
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
  const [catalog, setCatalog] = createSignal<ProvisioningTemplateSummary[]>([]);
  const [accessError, setAccessError] = createSignal<string | null>(null);
  const actionsState = createActionState(() => props.manifest);
  const { selectedAction, initial: actionInitial, action, open, close } = actionsState;
  const [actionUndo, setActionUndo] = createSignal<
    { label?: string; run: () => Promise<void> | void } | undefined
  >();
  const [selectedChannel, setSelectedChannel] = createSignal(props.id);
  const [channels, setChannels] = createSignal<SubscriptionChannels["channels"]>([]);
  const [canonicalUrl, setCanonicalUrl] = createSignal("");
  const [userId, setUserId] = createSignal<number | null>(null);
  const channelId = () => selectedChannel();

  const advancedActions = () =>
    [
      "subscriptions.assign",
      "subscriptions.unassign",
      "subscriptions.set_user",
      "subscriptions.rotate_token",
      "subscriptions.set_access_group",
      "subscriptions.set_billing_mode",
    ].flatMap((id) => {
      const candidate = action(id);
      return candidate ? [candidate] : [];
    });
  const snapshot = () => data()?.snapshot;
  const fixedBilling = () => data()?.billing_mode === "fixed";
  const fixedQuota = () => snapshot()?.quotas.find((quota) => quota.id === 0);
  const updateQuotaDefaults = () => {
    const quota = fixedQuota();
    return {
      bytes: quota?.terms.bytes ?? 0,
      expires_at: quota?.terms.expires_at ?? 0,
    };
  };
  const assignments = () => data()?.assignments ?? [];
  const activeQuotaId = () => data()?.summary.active_quota_id ?? null;
  const observations = () => data()?.observations;
  const usageWindows = () =>
    [...(observations()?.quota_usage_windows ?? [])].reverse().slice(0, 24);
  const ipWindows = () => (observations()?.ip_access_windows ?? []).slice(0, 50);
  const observedIpCount = () =>
    new Set((observations()?.ip_access_windows ?? []).map((window) => window.ip)).size;
  const subscriptionUrl = () => {
    const value = data()?.subscription_url || canonicalUrl();
    if (!value) return "";
    if (/^https?:\/\//i.test(value)) return value;
    try {
      return new URL(value, window.location.origin).toString();
    } catch {
      return value;
    }
  };
  const hasChanges = createMemo(() => {
    const current = [...assignments()].sort().join(",");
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
      const [access, templates, inbounds, outbounds] = await Promise.all([
        runAction<SubscriptionAccess>("subscriptions.access", {
          subscription_id: channelId(),
        }),
        runAction<{ templates: ProvisioningTemplateSummary[] }>("provisioning_templates.list", {}),
        runAction<{ inbounds: InboundSummary[] }>("inbounds.list", {}),
        runAction<{ outbounds: OutboundSummary[] }>("outbounds.list", {}),
      ]);
      setAccess(access);
      setCatalog(templates.templates);
      setCatalogInbounds(inbounds.inbounds);
      setCatalogOutbounds(outbounds.outbounds);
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
    const previous = assignments();
    await applyAssignments(selectedNodes(), previous, true);
  }

  function openAction(
    current: ActionSpec | undefined,
    extra: Record<string, unknown> = {},
    undo?: { label?: string; run: () => Promise<void> | void },
  ) {
    if (!current) return;
    setActionUndo(undo);
    open(current, { subscription_id: channelId(), ...extra });
  }

  const modal = useModal("subscription", () => props.onClose());

  onMount(() => {
    void load(true);
    void loadNodes();
    void loadAccess();
    void loadChannels();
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
      class={modal.backdropClass()}
      onClick={modal.onBackdropClick}
    >
      <div class="modal detail-modal" role="dialog" aria-modal="true">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="users" size={22} /></span>
          <div class="modal-bar-copy">
            <h2>{t("subscription.title")} #{userId() ?? props.id}{data()?.name ? ` · ${data()!.name}` : ""}</h2>
            <p>{t("subscription.snapshotSubtitle")}</p>
          </div>
          <div class="modal-bar-actions">
            <Show when={advancedActions().length > 0}>
              <Menu title={t("common.moreActions")}>
                <For each={advancedActions()}>
                  {(item) => (
                    <button
                      class="menu-item"
                      onClick={() =>
                        openAction(
                          item,
                          item.id === "subscriptions.set_billing_mode"
                            ? { billing_mode: data()?.billing_mode ?? "stacked" }
                            : undefined,
                        )
                      }
                    >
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
                          {channel.access_group_id ?? t("subscription.noAccessGroup")}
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
                  <div class="detail-stat-value">
                    {detail().summary.net_remaining_bytes === null &&
                    detail().summary.remaining_bytes === null
                      ? t("common.unlimited")
                      : bytes(detail().summary.net_remaining_bytes ?? detail().summary.remaining_bytes ?? 0)}
                  </div>
                  <div class="stat-detail">{num(detail().summary.quotas)} {t("subscription.remainingUnit")}</div>
                </div>

                <div class="detail-stat">
                  <span class="detail-stat-icon"><Icon name="globe" size={18} /></span>
                  <div class="stat-label">{t("subscription.observedIps")}</div>
                  <div class="detail-stat-value">{num(observedIpCount())}</div>
                  <div class="stat-detail">
                    {t("subscription.evidenceRetention", {
                      days: num(observations()?.retention_days ?? 0),
                    })}
                  </div>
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

              <section class="grant-section">
                <div class="grant-section-head">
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

              <section class="grant-section">
                <div class="grant-section-head">
                  <div>
                    <h3>{t("subscription.observations")}</h3>
                    <p class="muted">
                      {t("subscription.evidenceRetention", {
                        days: num(observations()?.retention_days ?? 0),
                      })}
                    </p>
                  </div>
                </div>
                <p class="muted small">{t("subscription.evidenceNote")}</p>

                <h4>{t("subscription.usageWindows")}</h4>
                <Show
                  when={usageWindows().length > 0}
                  fallback={<p class="muted">{t("subscription.noUsageWindows")}</p>}
                >
                  <div class="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>{t("subscription.windowStart")}</th>
                          <th>{t("subscription.windowEnd")}</th>
                          <th>{t("subscription.bytesUsed")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={usageWindows()}>
                          {(window) => (
                            <tr>
                              <td class="small">{dateTime(window.started_at)}</td>
                              <td class="small">{dateTime(window.ended_at)}</td>
                              <td>{bytes(window.bytes)}</td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </div>
                </Show>

                <h4>{t("subscription.ipAccessWindows")}</h4>
                <Show
                  when={ipWindows().length > 0}
                  fallback={<p class="muted">{t("subscription.noIpWindows")}</p>}
                >
                  <div class="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>{t("subscription.protocol")}</th>
                          <th>{t("subscription.ipAddress")}</th>
                          <th>{t("subscription.windowStart")}</th>
                          <th>{t("subscription.windowEnd")}</th>
                          <th>{t("subscription.bytesUsed")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={ipWindows()}>
                          {(window) => (
                            <tr>
                              <td class="mono small">{window.protocol}</td>
                              <td class="mono small">
                                {window.ip}{" "}
                                <span class="muted">v{window.version}</span>
                              </td>
                              <td class="small">{dateTime(window.started_at)}</td>
                              <td class="small">{dateTime(window.ended_at)}</td>
                              <td>{bytes(window.bytes)}</td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </div>
                </Show>
              </section>

              <section class="grant-section">
                <div class="grant-section-head">
                  <div>
                    <h3 class="title-with-info">
                      {t("subscription.accessAndQuotas")}
                      <InfoHint
                        title={t("accessQuotas.infoTitle")}
                        info={t("accessQuotas.info")}
                        class="table-info-button"
                      />
                    </h3>
                    <p class="muted">
                      {access()?.access_group_id ?? t("subscription.noAccessGroup")}
                      {" · "}
                      {num(snapshot()?.quotas.length ?? 0)} {t("common.quotas")}
                      {" · "}
                      {billingModeLabel(detail().billing_mode)}
                    </p>
                  </div>
                  <Menu
                    label={t("subscription.applyTemplate")}
                    icon="plus"
                    title={t("subscription.applyTemplate")}
                  >
                    <For each={catalog().filter((item) => item.enabled)}>
                      {(item) => (
                        <button
                          class="menu-item"
                          onClick={() =>
                            openAction(action("subscriptions.apply_template"), {
                              template_id: item.template_id,
                            })
                          }
                        >
                          <Icon name="quota-plus" size={15} />
                          <span>
                            {item.name}
                            <span class="subtle small"> {templatePlan(item)}</span>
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
                  when={(snapshot()?.quotas.length ?? 0) > 0}
                  fallback={<p class="muted">{t("subscription.noQuotas")}</p>}
                >
                  <div class="grant-list">
                    <For each={snapshot()?.quotas ?? []}>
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
                              <Show when={fixedBilling() && quota.id === 0 && !quota.burned}>
                                <button
                                  class="icon-button"
                                  onClick={() =>
                                    openAction(
                                      action("subscriptions.update_quota"),
                                      updateQuotaDefaults(),
                                    )
                                  }
                                  title={t("subscription.updateQuota")}
                                  aria-label={t("subscription.updateQuota")}
                                >
                                  <Icon name="template" size={15} />
                                </button>
                              </Show>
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
                              <Show when={!quota.burned ? action("subscriptions.void_quota") : undefined}>
                                {(voidAction) => (
                                  <button
                                    class="icon-button danger-hover"
                                    onClick={() =>
                                      openAction(voidAction(), { quota_id: quota.id })
                                    }
                                    title={t("subscription.voidQuota")}
                                    aria-label={t("subscription.voidQuota")}
                                  >
                                    <Icon name="shield-off" size={15} />
                                  </button>
                                )}
                              </Show>
                            </div>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </Show>
                <Show
                  when={!fixedBilling()}
                  fallback={
                    <Menu
                      label={t("subscription.updateQuota")}
                      icon="quota-plus"
                      title={t("subscription.updateQuota")}
                    >
                      <button
                        class="menu-item"
                        onClick={() =>
                          openAction(
                            action("subscriptions.update_quota"),
                            updateQuotaDefaults(),
                          )
                        }
                      >
                        <Icon name="quota-plus" size={15} />
                        {t("subscription.updateQuota")}
                      </button>
                    </Menu>
                  }
                >
                  <Menu label={t("subscription.addQuota")} icon="quota-plus" title={t("subscription.addQuota")}>
                    <button
                      class="menu-item"
                      onClick={() => openAction(action("subscriptions.activate_quota"))}
                    >
                      <Icon name="quota-plus" size={15} />
                      {t("subscription.addQuota")}
                    </button>
                  </Menu>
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
    <ActionModalHost
      action={selectedAction()}
      initial={actionInitial()}
      hideFields={["subscription_id"]}
      undo={actionUndo()}
      onClose={close}
      onExecuted={() => {
        props.onExecuted();
        void load(false);
        void loadAccess();
      }}
    />
    </>
  );
}

function shortId(value: string): string {
  return value.length > 12 ? `${value.slice(0, 8)}…${value.slice(-3)}` : value;
}

function templatePlan(pkg: ProvisioningTemplateSummary): string {
  const quota =
    pkg.quota_bytes === null
      ? "Access only"
      : pkg.quota_bytes === 0
        ? t("catalog.unlimited")
        : bytes(pkg.quota_bytes);
  const duration = pkg.validity_seconds
    ? `${Math.max(1, Math.round(pkg.validity_seconds / 86_400))} days`
    : t("catalog.neverExpires");
  return `${quota} · ${duration}`;
}

function billingModeLabel(mode: BillingMode): string {
  return mode === "fixed" ? t("billingMode.fixed") : t("billingMode.stacked");
}

function quotaState(
  quota: QuotaSnapshot,
  activeQuotaId: number | null,
): { label: string; tone: string } {
  if (quota.burned) return { label: t("subscription.burned"), tone: "danger" };
  if (quota.exhausted) return { label: t("subscription.exhausted"), tone: "muted" };
  if (quota.id === activeQuotaId) return { label: t("subscription.active"), tone: "ok" };
  if (quota.terms.expires_at !== null && quota.terms.expires_at <= Date.now() / 1000) {
    return { label: t("subscription.expired"), tone: "muted" };
  }
  return { label: t("subscription.paused"), tone: "muted" };
}

function quotaExpiry(quota: QuotaSnapshot): string {
  if (quota.terms.expires_at === null) return t("subscription.noExpiry");
  return dateTime(quota.terms.expires_at);
}

function quotaQuota(quota: QuotaSnapshot): string {
  const remaining = quota.remaining_bytes;
  const total = quota.terms.bytes;
  const remainingText =
    remaining === null ? t("common.unlimited") : bytes(quota.net_remaining_bytes ?? remaining);
  const totalText = total === null ? t("common.unlimited") : bytes(total);
  return `${remainingText} / ${totalText}`;
}
