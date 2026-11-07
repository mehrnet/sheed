import { createEffect, createSignal, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { FlowGraph, type FlowEdge, type FlowNode } from "../components/FlowGraph";
import { Icon } from "../components/Icon";
import { ErrorPanel, Loading } from "../components/ui";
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
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="route" size={14} /> {t("routing.eyebrow")}</div>
          <h1>{t("nav.routing")}</h1>
          <p class="muted">{t("routing.subtitle")}</p>
        </div>
        <div class="page-actions">
          <button
            class="icon-button"
            onClick={() => void load()}
            title={t("common.refresh")}
            aria-label={t("common.refresh")}
          >
            <Icon name="refresh" size={17} />
          </button>
        </div>
      </section>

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
              <FlowGraph
                nodes={current().nodes}
                edges={current().edges}
                emptyLabel={t("routing.emptyTitle")}
              />
            </Show>
          </>
        )}
      </Show>
    </div>
  );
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
