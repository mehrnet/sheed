import { createEffect, createSignal, For, onCleanup, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Job, Manifest, NodeSummary, NodesUpdateSummary } from "../types";
import { Icon } from "../components/Icon";
import { ExtraActions } from "../components/ExtraActions";
import { Menu } from "../components/Menu";
import { ActionModalHost, ResourceTable, RowActionButton } from "../components/ActionPage";
import { UpdateProgress } from "../components/UpdateProgress";
import { createActionList, createActionState } from "../actionPage";
import { relative } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { nodesHintDetails } from "../hints";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";
import { copyText } from "../clipboard";
import { locationLabel } from "../location";

const ACTIVE_UPDATE_STATUSES = new Set(["queued", "preparing", "downloading", "verifying", "installing", "restarting"]);

export function Nodes(props: { manifest: Manifest; refresh: number }) {
  const actions = createActionState(() => props.manifest);
  const { selectedAction, initial, open, close } = actions;
  const [updateInfo, setUpdateInfo] = createSignal<NodesUpdateSummary | null>(null);
  const { items: nodes, loading, error, setError, load } = createActionList<NodeSummary>({
    fetchItems: async () => {
      const response = await runAction<{ nodes: NodeSummary[]; update: NodesUpdateSummary }>("nodes.list", {});
      setUpdateInfo(response.update);
      return response.nodes;
    },
    key: (node) => node.node_id,
    refresh: () => props.refresh,
  });

  const provisionAction = () => actions.action("nodes.provision");
  const enrollAction = () => actions.action("nodes.enroll");
  const drainAction = () => actions.action("nodes.drain");
  const revokeAction = () => actions.action("nodes.revoke");
  const syncAction = () => actions.action("nodes.sync");
  const updateAction = () => actions.action("nodes.update");

  let pollTimer: number | undefined;
  createEffect(() => {
    const active = nodes().some(
      (node) => node.update_job && ACTIVE_UPDATE_STATUSES.has(node.update_job.status),
    );
    if (pollTimer !== undefined) {
      window.clearTimeout(pollTimer);
      pollTimer = undefined;
    }
    if (active) {
      pollTimer = window.setTimeout(() => void load(), 1500);
    }
  });
  onCleanup(() => {
    if (pollTimer !== undefined) window.clearTimeout(pollTimer);
  });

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

  function toggleRevocation(node: NodeSummary) {
    open(revokeAction(), { node_id: node.node_id, revoked: !node.revoked });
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
            <button class="primary" onClick={() => open(action())}>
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
        <Show when={updateInfo()?.latest_version}>
          <span class="latest-version-chip">
            {t("updates.latestVersion")}: <strong class="mono">v{updateInfo()!.latest_version}</strong>
          </span>
        </Show>
        <Menu title={t("common.moreActions")}>
          <Show when={enrollAction()}>
            {(action) => (
              <button class="menu-item" onClick={() => open(action())}>
                <Icon name="server-plus" size={15} />
                {tOr(`actions.${action().id}.title`, action().title)}
              </button>
            )}
          </Show>
          <Show when={drainAction()}>
            {(action) => (
              <button class="menu-item danger" onClick={() => open(action())}>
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

      <ResourceTable
        loading={loading()}
        error={error()}
        retry={() => void load()}
        loadingLabel={t("nodes.loading")}
        empty={nodes().length === 0}
        emptyIcon="server"
        emptyTitle={t("nodes.emptyTitle")}
        emptyBody={t("nodes.emptyBody")}
        tableClass="responsive-table"
      >
        <table>
                <thead>
                  <tr>
                    <th class="sticky-identity">{t("nodes.colNode")}</th>
                    <th>{t("nodes.colStatus")}</th>
                    <th>{t("nodes.colVersion")}</th>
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
                        <td data-label={t("nodes.colVersion")}>
                          <div class="node-version">
                            <span class="mono">
                              {node.version ? `v${node.version}` : t("nodes.versionUnknown")}
                            </span>
                            <Show when={node.update_available}>
                              <span class="update-badge">{t("nodes.updateAvailable")}</span>
                            </Show>
                            <Show when={node.update_job}>
                              {(job) => <UpdateProgress job={job()} compact />}
                            </Show>
                          </div>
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
                            <Show when={updateAction() && node.update_supported && node.online}>
                              <RowActionButton
                                icon="download"
                                label={t("nodes.update")}
                                loading={!!node.update_job && ACTIVE_UPDATE_STATUSES.has(node.update_job.status)}
                                onClick={() => open(updateAction(), { node_id: node.node_id })}
                              >
                                <span class="action-label">{t("nodes.updateShort")}</span>
                              </RowActionButton>
                            </Show>
                            <Show when={syncAction()}>
                              <RowActionButton
                                icon="refresh"
                                label={t("nodes.sync")}
                                onClick={() => void syncNode(node)}
                              >
                                <span class="action-label">{t("nodes.syncShort")}</span>
                              </RowActionButton>
                            </Show>
                            <RowActionButton
                              icon={node.revoked ? "check" : "shield-off"}
                              label={node.revoked ? t("nodes.restore") : t("nodes.revoke")}
                              danger={!node.revoked}
                              onClick={() => toggleRevocation(node)}
                            >
                              <span class="action-label">
                                {node.revoked ? t("nodes.restoreShort") : t("nodes.revokeShort")}
                              </span>
                            </RowActionButton>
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
