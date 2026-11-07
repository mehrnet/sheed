import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { ActionSpec, Manifest, NodeSummary } from "../types";
import { Icon } from "../components/Icon";
import { ActionLauncher, launcherActions } from "../components/ActionLauncher";
import { ActionModal } from "../components/ActionModal";
import { ErrorPanel, Loading, relative } from "../components/ui";
import { dateTime, num, t } from "../i18n";

export function Nodes(props: { manifest: Manifest; refresh: number }) {
  const [nodes, setNodes] = createSignal<NodeSummary[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();

  const actions = () => launcherActions(props.manifest, "nodes");
  const revokeAction = () => props.manifest.actions.find((action) => action.id === "nodes.revoke");

  async function load() {
    setLoading(true);
    setError(null);
    setNodes([]);
    try {
      const response = await runAction<{ nodes: NodeSummary[] }>("nodes.list", {});
      setNodes(response.nodes);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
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

  function toggleRevocation(node: NodeSummary) {
    const action = revokeAction();
    if (!action) return;
    openAction(action, { node_id: node.node_id, revoked: !node.revoked });
  }

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="server" size={14} /> {t("nodes.eyebrow")}</div>
          <h1>{t("nav.nodes")}</h1>
          <p class="muted">{t("nodes.subtitle")}</p>
        </div>
        <span class="count-pill">{num(nodes().length)} {t("nav.nodes")}</span>
      </section>

      <ActionLauncher actions={actions()} onSelect={(action) => openAction(action)} />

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
          <section class="table-card">
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("nodes.colNode")}</th>
                    <th>{t("nodes.colStatus")}</th>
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
                        <td>
                          <span class="cell-with-icon">
                            <span class="cell-icon"><Icon name="server" size={15} /></span>
                            <span class="mono strong">{node.node_id}</span>
                          </span>
                        </td>
                        <td>
                          <span class={`node-status ${node.revoked ? "bad" : "ok"}`}>
                            <span class="status-dot" />
                            {node.revoked ? t("nodes.revoked") : t("nodes.active")}
                          </span>
                        </td>
                        <td>{node.last_seen_at ? relative(node.last_seen_at) : "—"}</td>
                        <td>{dateTime(node.created_at)}</td>
                        <td>
                          <span class="mono subtle" title={node.cert_fingerprint}>
                            {node.cert_fingerprint.slice(0, 12)}…
                          </span>
                        </td>
                        <td class="row-action">
                          <button
                            class={`icon-button ${node.revoked ? "" : "danger-hover"}`}
                            onClick={() => toggleRevocation(node)}
                            title={node.revoked ? t("nodes.restore") : t("nodes.revoke")}
                            aria-label={node.revoked ? t("nodes.restore") : t("nodes.revoke")}
                          >
                            <Icon name={node.revoked ? "check" : "shield-off"} size={17} />
                          </button>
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
