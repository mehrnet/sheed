import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { ActionSpec, Job, Manifest, NodeSummary } from "../types";
import { Icon } from "../components/Icon";
import { ExtraActions } from "../components/ExtraActions";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { ErrorPanel, Loading, relative } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { nodesHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";
import { copyText } from "../clipboard";
import { locationLabel } from "../location";

export function Nodes(props: { manifest: Manifest; refresh: number }) {
  const [nodes, setNodes] = createSignal<NodeSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();

  const provisionAction = () => props.manifest.actions.find((action) => action.id === "nodes.provision");
  const enrollAction = () => props.manifest.actions.find((action) => action.id === "nodes.enroll");
  const drainAction = () => props.manifest.actions.find((action) => action.id === "nodes.drain");
  const revokeAction = () => props.manifest.actions.find((action) => action.id === "nodes.revoke");
  const syncAction = () => props.manifest.actions.find((action) => action.id === "nodes.sync");

  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    // Only show the skeleton when there is nothing to keep on screen, and
    // never clear the table for a background refresh.
    const showSkeleton = nodes().length === 0;
    if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const response = await runAction<{ nodes: NodeSummary[] }>("nodes.list", {});
      setNodes((current) => {
        // Reuse objects for nodes that are still present so Solid's keyed
        // <For> does not tear down and rebuild unchanged rows.
        const byId = new Map(current.map((node) => [node.node_id, node]));
        return response.nodes.map((node) => byId.get(node.node_id) ?? node);
      });
    } catch (cause) {
      setError(errorMessage(cause));
      if (nodes().length === 0) setNodes([]);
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

  async function syncNode(node: NodeSummary) {
    if (!syncAction()) return;
    try {
      const response = await runAction<{ job: Job }>("nodes.sync", { node_id: node.node_id });
      showToast(t("result.nodeSyncQueued", { id: String(response.job.job_id) }), {
        duration: 3_000,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  function openAction(action: ActionSpec, values?: Record<string, unknown>) {
    setInitial(values);
    setSelectedAction(action);
  }

  function toggleRevocation(node: NodeSummary) {
    const action = revokeAction();
    if (!action) return;
    openAction(action, { node_id: node.node_id, revoked: !node.revoked });
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.nodes")}
        info={t("nodes.subtitle")}
        details={nodesHintDetails()}
      >
        <Show when={provisionAction()}>
          {(action) => (
            <button class="primary" onClick={() => openAction(action())}>
              <Icon name="server-plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <ExtraActions
          manifest={props.manifest}
          ids={["nodes.set_address", "nodes.set_location"]}
          onExecuted={() => void load()}
        />
        <Menu title={t("common.moreActions")}>
          <Show when={enrollAction()}>
            {(action) => (
              <button class="menu-item" onClick={() => openAction(action())}>
                <Icon name="server-plus" size={15} />
                {tOr(`actions.${action().id}.title`, action().title)}
              </button>
            )}
          </Show>
          <Show when={drainAction()}>
            {(action) => (
              <button class="menu-item danger" onClick={() => openAction(action())}>
                <Icon name="power" size={15} />
                {tOr(`actions.${action().id}.title`, action().title)}
              </button>
            )}
          </Show>
          <div class="menu-separator" />
          <button class="menu-item" onClick={() => void load()}>
            <Icon name="refresh" size={15} /> {t("common.refresh")}
          </button>
        </Menu>
      </PageHeader>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("nodes.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={nodes().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="server" size={28} /></div>
              <h3>{t("nodes.emptyTitle")}</h3>
              <p>{t("nodes.emptyBody")}</p>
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
                    <th class="sticky-identity">{t("nodes.colNode")}</th>
                    <th>{t("nodes.colStatus")}</th>
                    <th>{t("nodes.colConvergence")}</th>
                    <th>{t("nodes.colLastSeen")}</th>
                    <th>{t("nodes.colCreated")}</th>
                    <th>{t("nodes.colFingerprint")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={nodes()}>
                    {(node) => (
                      <tr>
                        <td class="sticky-identity">
                          <span class="cell-with-icon copy-value">
                            <span class="cell-icon"><Icon name="server" size={15} /></span>
                            <span class="user-cell-copy">
                              <span class="mono strong">{node.node_id}</span>
                              <span class="user-cell-name">{locationLabel(node)}</span>
                            </span>
                            <button
                              class="icon-button copy-inline"
                              onClick={() => void copyText(node.node_id)}
                              title={t("common.copy")}
                              aria-label={t("common.copy")}
                            >
                              <Icon name="copy" size={13} />
                            </button>
                          </span>
                        </td>
                        <td data-label={t("nodes.colStatus")}>
                          <span class={`node-status ${node.revoked ? "bad" : "ok"}`}>
                            <span class="status-dot" />
                            {node.revoked ? t("nodes.revoked") : t("nodes.active")}
                          </span>
                        </td>
                        <td data-label={t("nodes.colConvergence")}>
                          <Convergence node={node} />
                        </td>
                        <td data-label={t("nodes.colLastSeen")}>{node.last_seen_at ? relative(node.last_seen_at) : "—"}</td>
                        <td data-label={t("nodes.colCreated")}>{dateTime(node.created_at)}</td>
                        <td data-label={t("nodes.colFingerprint")}>
                          <span class="copy-value">
                            <span class="mono subtle" title={node.cert_fingerprint}>
                              {node.cert_fingerprint.slice(0, 12)}…
                            </span>
                            <button
                              class="icon-button copy-inline"
                              onClick={() => void copyText(node.cert_fingerprint)}
                              title={t("common.copy")}
                              aria-label={t("common.copy")}
                            >
                              <Icon name="copy" size={13} />
                            </button>
                          </span>
                        </td>
                        <td class="row-action">
                          <div class="row-actions">
                            <Show when={syncAction()}>
                              <button
                                class="icon-button"
                                onClick={() => void syncNode(node)}
                                title={t("nodes.sync")}
                                aria-label={t("nodes.sync")}
                              >
                                <Icon name="refresh" size={17} />
                                <span class="action-label">{t("nodes.syncShort")}</span>
                              </button>
                            </Show>
                            <button
                              class={`icon-button ${node.revoked ? "" : "danger-hover"}`}
                              onClick={() => toggleRevocation(node)}
                              title={node.revoked ? t("nodes.restore") : t("nodes.revoke")}
                              aria-label={node.revoked ? t("nodes.restore") : t("nodes.revoke")}
                            >
                              <Icon name={node.revoked ? "check" : "shield-off"} size={17} />
                              <span class="action-label">
                                {node.revoked ? t("nodes.restoreShort") : t("nodes.revokeShort")}
                              </span>
                            </button>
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

/**
 * Shows whether the node has applied the policy the panel last sent. A node can
 * be online and still not converged, or online with a failed apply.
 */
function Convergence(props: { node: NodeSummary }) {
  const tone = () => {
    if (!props.node.online) return "idle";
    if (props.node.last_error) return "bad";
    if (props.node.policy_matches === true) return "ok";
    if (props.node.policy_matches === false) return "warn";
    return "idle";
  };
  const label = () => {
    if (!props.node.online) return t("nodes.state.offline");
    if (props.node.last_error) return t("nodes.state.error");
    if (props.node.policy_matches === true) {
      return t("nodes.state.converged", {
        generation: props.node.applied_policy_generation ?? 0,
      });
    }
    if (props.node.policy_matches === false) {
      return t("nodes.state.drift", {
        applied: props.node.applied_policy_generation ?? "—",
        expected: props.node.expected_policy_generation ?? "—",
      });
    }
    return t("nodes.state.pending");
  };
  const title = () => {
    const parts: string[] = [];
    if (props.node.last_error) parts.push(props.node.last_error);
    const cores = props.node.cores ?? [];
    if (cores.length > 0) {
      parts.push(
        cores
          .map((core) => `${core.core} ${core.available ? core.version ?? "ok" : "unavailable"}`)
          .join("\n"),
      );
    }
    if (props.node.blackholed_routes != null) {
      parts.push(`${t("fleet.blackholed")}: ${num(props.node.blackholed_routes)}`);
    }
    if (props.node.apply_ms != null) {
      parts.push(`${t("fleet.apply")}: ${num(props.node.apply_ms)} ms`);
    }
    const health = props.node.core_health ?? [];
    if (health.length > 0) {
      parts.push(
        health
          .map(
            (core) =>
              `${core.core}: ${core.running ? "running" : "stopped"} · ${core.sessions} sessions`,
          )
          .join("\n"),
      );
    }
    return parts.join("\n");
  };
  return (
    <span class={`node-status ${tone()}`} title={title() || undefined}>
      <span class="status-dot" />
      {label()}
      <Show when={props.node.last_error}>
        <Icon name="alert" size={13} />
      </Show>
    </span>
  );
}
