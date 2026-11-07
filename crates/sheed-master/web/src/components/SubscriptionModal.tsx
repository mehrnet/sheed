import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, getSubscription, runAction } from "../api";
import type {
  ActionSpec,
  Manifest,
  NodeSummary,
  PackageSnapshot,
  SubscriptionSnapshot,
  SubscriptionSummary,
} from "../types";
import { Icon, actionIcon } from "./Icon";
import { ActionForm } from "./ActionForm";
import { Menu } from "./Menu";
import { ErrorPanel, Loading, bytes, centi } from "./ui";
import { dateTime, num, t, tOr } from "../i18n";

interface Detail {
  subscription_id: number;
  control_version: number;
  snapshot: SubscriptionSnapshot;
  summary: SubscriptionSummary;
  assignments: string[];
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
  const [selectedNode, setSelectedNode] = createSignal<string | null>(null);
  const [assignmentBusy, setAssignmentBusy] = createSignal(false);
  const [assignmentError, setAssignmentError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [actionInitial, setActionInitial] = createSignal<Record<string, unknown>>({});

  const action = (id: string) => props.manifest.actions.find((candidate) => candidate.id === id);
  const snapshot = () => data()?.snapshot;
  const assigned = () => data()?.assignments ?? [];
  const assignedNodes = () =>
    assigned().map(
      (id) =>
        nodes().find((node) => node.node_id === id) ?? {
          node_id: id,
          revoked: false,
          created_at: 0,
          last_seen_at: null,
          cert_fingerprint: "",
        },
    );

  async function load(initialLoad = false) {
    if (initialLoad) {
      setLoading(true);
      setData(null);
    }
    setError(null);
    try {
      setData(await getSubscription(props.id));
    } catch (cause) {
      setError(errorMessage(cause));
      if (initialLoad) setData(null);
    } finally {
      if (initialLoad) setLoading(false);
    }
  }

  async function loadNodes() {
    setNodesError(null);
    try {
      const response = await runAction<{ nodes: NodeSummary[] }>("nodes.list", {});
      setNodes(response.nodes);
      if (!selectedNode() && response.nodes[0]) setSelectedNode(response.nodes[0].node_id);
    } catch (cause) {
      setNodesError(errorMessage(cause));
    }
  }

  async function assign() {
    const node = selectedNode();
    if (!node) return;
    setAssignmentBusy(true);
    setAssignmentError(null);
    try {
      await runAction("subscriptions.assign", {
        subscription_id: props.id,
        node_id: node,
      });
      props.onExecuted();
      await load(false);
    } catch (cause) {
      setAssignmentError(errorMessage(cause));
    } finally {
      setAssignmentBusy(false);
    }
  }

  async function unassign(node: string) {
    setAssignmentBusy(true);
    setAssignmentError(null);
    try {
      await runAction("subscriptions.unassign", {
        subscription_id: props.id,
        node_id: node,
      });
      props.onExecuted();
      await load(false);
    } catch (cause) {
      setAssignmentError(errorMessage(cause));
    } finally {
      setAssignmentBusy(false);
    }
  }

  function openAction(current: ActionSpec | undefined, extra: Record<string, unknown> = {}) {
    if (!current) return;
    setActionInitial({ subscription_id: props.id, ...extra });
    setSelectedAction(current);
  }

  onMount(() => {
    void load(true);
    void loadNodes();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") props.onClose();
    };
    document.addEventListener("keydown", onKey);
    document.body.classList.add("modal-open");
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      document.body.classList.remove("modal-open");
    });
  });

  createEffect(
    on(
      () => props.refresh,
      () => void load(false),
      { defer: true },
    ),
  );

  return (
    <div
      class="modal-backdrop action-backdrop"
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal detail-modal" role="dialog" aria-modal="true">
        <header class="action-modal-head">
          <span class="action-modal-icon"><Icon name="package" size={22} /></span>
          <div class="action-modal-copy">
            <div class="eyebrow">{t("subscription.eyebrow")}</div>
            <h2>{t("subscription.title")} #{props.id}</h2>
            <p>{t("subscription.snapshotSubtitle")}</p>
          </div>
          <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
            <Icon name="x" size={18} />
          </button>
        </header>

        <Show when={error()}>
          <ErrorPanel message={error()!} retry={() => void load(true)} />
        </Show>
        <Show when={loading()}>
          <Loading label={t("subscription.loading")} rows={4} />
        </Show>

        <Show when={!loading() && data()}>
          {(detail) => (
            <>
              <Show when={selectedAction()}>
                {(current) => (
                  <section class="inline-action-panel">
                    <header class="inline-action-head">
                      <span class="inline-action-icon">
                        <Icon name={actionIcon(current().id)} size={18} />
                      </span>
                      <strong>{tOr(`actions.${current().id}.title`, current().title)}</strong>
                      <button class="icon-button" onClick={() => setSelectedAction(null)} aria-label={t("common.close")}>
                        <Icon name="x" size={16} />
                      </button>
                    </header>
                    <ActionForm
                      action={current()}
                      initial={actionInitial()}
                      hideFields={["subscription_id"]}
                      onExecuted={() => {
                        props.onExecuted();
                        void load(false);
                      }}
                    />
                  </section>
                )}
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
                  <div class="stat-label">{t("subscription.balance")}</div>
                  <div class="detail-stat-value">
                    {centi(detail().summary.balance_centi)}
                    <span class="currency">{t("subscription.currency")}</span>
                  </div>
                  <div class="stat-detail">{t("subscription.balanceUnit")}</div>
                </div>

                <div class="detail-stat">
                  <span class="detail-stat-icon"><Icon name="activity" size={18} /></span>
                  <div class="stat-label">{t("subscription.remaining")}</div>
                  <div class="detail-stat-value">{bytes(detail().summary.remaining_bytes)}</div>
                  <div class="stat-detail">{num(detail().summary.packages)} {t("subscription.remainingUnit")}</div>
                </div>

                <div class="detail-stat">
                  <div class="detail-stat-top">
                    <span class="detail-stat-icon"><Icon name="devices" size={18} /></span>
                    <Menu title={t("subscription.setDevices")}>
                      <button class="menu-item" onClick={() => openAction(action("subscriptions.set_devices"))}>
                        <Icon name="devices" size={15} /> {t("subscription.setDevices")}
                      </button>
                    </Menu>
                  </div>
                  <div class="stat-label">{t("subscription.activeDevices")}</div>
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
                    <h3>{t("subscription.assignedNodes")}</h3>
                    <div class="assigned-list">
                      <Show when={assignedNodes().length > 0} fallback={<span class="muted">{t("subscription.noAssignment")}</span>}>
                        <For each={assignedNodes()}>
                          {(node) => (
                            <span class="assigned-node">
                              <Icon name="server" size={14} />
                              <span class="mono">{shortId(node.node_id)}</span>
                              <button
                                class="assigned-remove"
                                disabled={assignmentBusy()}
                                onClick={() => void unassign(node.node_id)}
                                aria-label={t("subscription.unassign")}
                                title={t("subscription.unassign")}
                              >
                                <Icon name="x" size={13} />
                              </button>
                            </span>
                          )}
                        </For>
                      </Show>
                    </div>
                  </div>
                  <div class="assignment-controls">
                    <Menu
                      label={selectedNode() ? shortId(selectedNode()!) : t("subscription.selectNode")}
                      icon="server"
                      title={t("subscription.selectNode")}
                    >
                      <Show when={nodes().length > 0} fallback={<div class="menu-empty">{t("subscription.noNodes")}</div>}>
                        <For each={nodes()}>
                          {(node) => (
                            <button class="menu-item" onClick={() => setSelectedNode(node.node_id)}>
                              <Icon name="server" size={15} />
                              <span class="mono">{shortId(node.node_id)}</span>
                              <span class={`node-status ${node.revoked ? "bad" : "ok"}`}>
                                {node.revoked ? t("nodes.revoked") : t("nodes.active")}
                              </span>
                            </button>
                          )}
                        </For>
                      </Show>
                    </Menu>
                    <button
                      class="primary compact"
                      disabled={!selectedNode() || assignmentBusy() || assigned().includes(selectedNode() ?? "")}
                      onClick={() => void assign()}
                    >
                      <Icon name="link" size={15} /> {t("subscription.assign")}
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
                    <h3>{t("subscription.packages")}</h3>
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
                      {(pkg) => <PackageCard pkg={pkg} onBurn={() => openAction(action("subscriptions.burn"), { package_id: pkg.id })} />}
                    </For>
                  </div>
                </Show>
              </section>

              <details class="advanced">
                <summary>{t("subscription.details")}</summary>
                <pre class="json-block">{JSON.stringify(detail().snapshot, null, 2)}</pre>
              </details>
            </>
          )}
        </Show>
      </div>
    </div>
  );
}

function PackageCard(props: { pkg: PackageSnapshot; onBurn: () => void }) {
  const amount = () => {
    const value = props.pkg.terms.amount;
    if ("Quota" in value) return `${num(value.Quota.gb)} GiB`;
    return `${num(value.Roaming.centi_per_gb)} centi/GiB`;
  };
  const icon = () => ("Quota" in props.pkg.terms.amount ? "package" : "globe");
  return (
    <div class={`package-card ${props.pkg.burned || props.pkg.exhausted ? "spent" : ""}`}>
      <span class="package-icon"><Icon name={icon()} size={18} /></span>
      <div class="package-copy">
        <strong>{amount()}</strong>
        <span>
          {t("subscription.expires")}: {dateTime(props.pkg.expires_at)}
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
        <Show when={props.pkg.burned}><span class="pill danger-danger">{t("subscription.burned")}</span></Show>
        <Show when={props.pkg.exhausted}><span class="pill">{t("subscription.exhausted")}</span></Show>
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
