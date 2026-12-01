import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { FlowGraph, type FlowEdge, type FlowNode } from "../components/FlowGraph";
import { Icon } from "../components/Icon";
import { ErrorPanel, Loading } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { routingHintDetails } from "../hints";
import { num, t } from "../i18n";

interface RoutingGraph {
  nodes: FlowNode[];
  edges: FlowEdge[];
  summary: {
    subscriptions: number;
    nodes: number;
    assignments: number;
    unassigned: number;
  };
}

export function Routing(props: { refresh: number }) {
  const [graph, setGraph] = createSignal<RoutingGraph | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      setGraph(await runAction<RoutingGraph>("routing.graph", {}));
    } catch (cause) {
      setError(errorMessage(cause));
      setGraph(null);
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

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.routing")}
        info={t("routing.subtitle")}
        details={routingHintDetails()}
      >
        <button
          class="icon-button"
          onClick={() => void load()}
          title={t("common.refresh")}
          aria-label={t("common.refresh")}
        >
          <Icon name="refresh" size={17} />
        </button>
      </PageHeader>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("routing.loading")} rows={4} />
      </Show>

      <Show when={!loading() && graph()}>
        {(current) => (
          <>
            <section class="log-count-grid">
              <CountCard
                icon="users"
                label={t("routing.countSubscriptions")}
                value={current().summary.subscriptions}
              />
              <CountCard
                icon="server"
                label={t("routing.countNodes")}
                value={current().summary.nodes}
              />
              <CountCard
                icon="link"
                label={t("routing.countAssignments")}
                value={current().summary.assignments}
              />
              <CountCard
                icon="unlink"
                label={t("routing.countUnassigned")}
                value={current().summary.unassigned}
                tone={current().summary.unassigned > 0 ? "warn" : undefined}
              />
            </section>

            <div class="routing-note">
              <Icon name="info" size={15} />
              <span>{t("routing.note")}</span>
            </div>

            <Show
              when={current().nodes.length > 0}
              fallback={
                <div class="empty-state">
                  <div class="empty-icon"><Icon name="route" size={28} /></div>
                  <h3>{t("routing.emptyTitle")}</h3>
                  <p>{t("routing.emptyBody")}</p>
                </div>
              }
            >
              <div class="routing-graph">
                <FlowGraph
                  nodes={current().nodes}
                  edges={current().edges}
                  emptyLabel={t("routing.emptyTitle")}
                />
              </div>
              <section class="routing-mobile-list">
                <h3>{t("routing.countAssignments")}</h3>
                <For each={mobileAssignments(current())}>
                  {(row) => (
                    <div class="routing-mobile-row">
                      <span class="status-dot ok" />
                      <span class="routing-mobile-from">{row.title}</span>
                      <Icon name="arrow-right" class="directional" size={13} />
                      <span class="routing-mobile-to">{row.nodes.join(", ")}</span>
                    </div>
                  )}
                </For>
              </section>
            </Show>
          </>
        )}
      </Show>
    </div>
  );
}

function mobileAssignments(graph: RoutingGraph): { title: string; nodes: string[] }[] {
  const byUser = new Map<string, { title: string; nodes: Set<string> }>();
  for (const edge of graph.edges) {
    const from = graph.nodes.find((node) => node.id === edge.from);
    const to = graph.nodes.find((node) => node.id === edge.to);
    const key = edge.from;
    const entry = byUser.get(key) ?? {
      title: from?.title ?? edge.from,
      nodes: new Set<string>(),
    };
    entry.nodes.add(to?.title ?? edge.to);
    byUser.set(key, entry);
  }
  return [...byUser.values()].map((entry) => ({
    title: entry.title,
    nodes: [...entry.nodes],
  }));
}

function CountCard(props: {
  icon: string;
  label: string;
  value: number;
  tone?: "warn";
}) {
  return (
    <div class={`job-count-card ${props.tone ?? ""}`}>
      <span class="job-count-icon"><Icon name={props.icon} size={18} /></span>
      <div>
        <div class="stat-label">{props.label}</div>
        <div class="job-count-value">{num(props.value)}</div>
      </div>
    </div>
  );
}
