import { For, Show, createMemo, createSignal } from "solid-js";
import { Icon } from "./Icon";
import { JsonView } from "./JsonView";
import { dateTime, t } from "../i18n";

export type FlowStatus = "pending" | "running" | "success" | "failed" | "warning" | "idle";

export interface FlowMetric {
  label: string;
  value: string;
  tone?: "ok" | "warn" | "danger";
}

export interface FlowNode {
  id: string;
  title: string;
  subtitle?: string;
  status: FlowStatus;
  at?: number | null;
  duration_secs?: number | null;
  metrics?: FlowMetric[];
  details?: unknown;
  column?: number;
  row?: number;
  icon?: string;
}

export interface FlowEdge {
  id?: string;
  from: string;
  to: string;
  label?: string;
  status?: FlowStatus;
  metrics?: FlowMetric[];
  details?: unknown;
}

const NODE_W = 200;
const NODE_H = 112;
const GAP_X = 44;
const GAP_Y = 18;
const PAD = 16;
let nextGraph = 1;

export function FlowGraph(props: {
  nodes: FlowNode[];
  edges: FlowEdge[];
  defaultSelected?: string;
  emptyLabel?: string;
}) {
  const [hovered, setHovered] = createSignal<FlowNode | null>(null);
  const [pinned, setPinned] = createSignal<FlowNode | null>(null);
  const markerId = `flow-arrow-${nextGraph++}`;

  const layout = createMemo(() => {
    const byColumn = new Map<number, FlowNode[]>();
    for (const node of props.nodes) {
      const column = node.column ?? 0;
      const list = byColumn.get(column) ?? [];
      list.push(node);
      byColumn.set(column, list);
    }
    const positions = new Map<string, { x: number; y: number; node: FlowNode }>();
    let maxColumn = 0;
    let maxRows = 0;
    for (const [column, list] of byColumn) {
      maxColumn = Math.max(maxColumn, column);
      list.sort((a, b) => (a.row ?? 0) - (b.row ?? 0));
      maxRows = Math.max(maxRows, list.length);
      list.forEach((node, index) => {
        positions.set(node.id, {
          x: PAD + column * (NODE_W + GAP_X),
          y: PAD + (node.row ?? index) * (NODE_H + GAP_Y),
          node,
        });
      });
    }
    const width = PAD * 2 + (maxColumn + 1) * NODE_W + maxColumn * GAP_X;
    const height = PAD * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * GAP_Y;
    return { positions, width: Math.max(width, NODE_W + PAD * 2), height: Math.max(height, NODE_H + PAD * 2) };
  });

  const paths = createMemo(() =>
    props.edges.flatMap((edge) => {
      const from = layout().positions.get(edge.from);
      const to = layout().positions.get(edge.to);
      if (!from || !to) return [];
      const x1 = from.x + NODE_W;
      const y1 = from.y + NODE_H / 2;
      const x2 = to.x;
      const y2 = to.y + NODE_H / 2;
      const dx = Math.max(44, Math.abs(x2 - x1) / 2);
      const forward = x2 >= x1;
      const c1 = forward ? x1 + dx : x1 - dx;
      const c2 = forward ? x2 - dx : x2 + dx;
      return [{
        edge,
        path: `M ${x1} ${y1} C ${c1} ${y1}, ${c2} ${y2}, ${x2} ${y2}`,
        labelX: (x1 + x2) / 2,
        labelY: (y1 + y2) / 2 - 10,
      }];
    }),
  );

  const defaultNode = () => {
    if (props.defaultSelected) {
      const found = props.nodes.find((node) => node.id === props.defaultSelected);
      if (found) return found;
    }
    return props.nodes[props.nodes.length - 1] ?? null;
  };
  const selected = () => pinned() ?? hovered() ?? defaultNode();

  function choose(node: FlowNode) {
    setPinned((current) => (current?.id === node.id ? null : node));
  }

  if (props.nodes.length === 0) {
    return <div class="flow-empty">{props.emptyLabel ?? t("flow.empty")}</div>;
  }

  return (
    <div class="flow-graph">
      <div class="flow-canvas-wrap">
        <div
          class="flow-canvas"
          style={{ width: `${layout().width}px`, height: `${layout().height}px` }}
        >
          <svg
            class="flow-edges"
            width={layout().width}
            height={layout().height}
            aria-hidden="true"
          >
            <defs>
              <marker
                id={markerId}
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 10 5 L 0 10 z" fill="currentColor" />
              </marker>
            </defs>
            <For each={paths()}>
              {(entry) => (
                <path
                  class={`flow-edge ${entry.edge.status ?? "idle"}`}
                  d={entry.path}
                  marker-end={`url(#${markerId})`}
                />
              )}
            </For>
          </svg>

          <For each={paths()}>
            {(entry) => (
              <Show when={entry.edge.label || entry.edge.metrics?.length}>
                <div
                  class={`flow-edge-label ${entry.edge.status ?? "idle"}`}
                  style={{ left: `${entry.labelX}px`, top: `${entry.labelY}px` }}
                >
                  {entry.edge.label}
                  <Show when={entry.edge.metrics?.[0]}>
                    {(metric) => (
                      <span class={`flow-edge-metric ${metric().tone ?? ""}`}>
                        {metric().label}: {metric().value}
                      </span>
                    )}
                  </Show>
                </div>
              </Show>
            )}
          </For>

          <For each={[...layout().positions.values()]}>
            {(position) => (
              <button
                type="button"
                class={`flow-node ${position.node.status} ${
                  selected()?.id === position.node.id ? "selected" : ""
                }`}
                style={{
                  left: `${position.x}px`,
                  top: `${position.y}px`,
                  width: `${NODE_W}px`,
                }}
                onMouseEnter={() => setHovered(position.node)}
                onMouseLeave={() => setHovered(null)}
                onFocus={() => setHovered(position.node)}
                onBlur={() => setHovered(null)}
                onClick={() => choose(position.node)}
                aria-pressed={pinned()?.id === position.node.id}
              >
                <span class="flow-node-top">
                  <span class={`flow-node-icon ${position.node.status}`}>
                    <Icon name={position.node.icon ?? statusIcon(position.node.status)} size={15} />
                  </span>
                  <span class="flow-node-copy">
                    <strong>{position.node.title}</strong>
                    <Show when={position.node.subtitle}>
                      <span>{position.node.subtitle}</span>
                    </Show>
                  </span>
                </span>
                <span class="flow-node-meta">
                  <span class={`flow-status ${position.node.status}`}>
                    {t(`flow.status.${position.node.status}`)}
                  </span>
                  <Show when={position.node.at}>
                    <span>{dateTime(position.node.at!)}</span>
                  </Show>
                  <Show when={position.node.duration_secs !== null && position.node.duration_secs !== undefined}>
                    <span>{duration(position.node.duration_secs!)}</span>
                  </Show>
                </span>
                <Show when={position.node.metrics && position.node.metrics.length > 0}>
                  <span class="flow-node-metrics">
                    <For each={(position.node.metrics ?? []).slice(0, 3)}>
                      {(metric) => (
                        <span class={`flow-metric ${metric.tone ?? ""}`}>
                          {metric.label}: <b>{metric.value}</b>
                        </span>
                      )}
                    </For>
                  </span>
                </Show>
              </button>
            )}
          </For>
        </div>
      </div>

      <div class="flow-detail">
        <Show
          when={selected()}
          fallback={<div class="flow-hint">{t("flow.hint")}</div>}
        >
          {(node) => (
            <>
              <div class="flow-detail-head">
                <div class="flow-detail-title">
                  <span class={`flow-node-icon ${node().status}`}>
                    <Icon name={node().icon ?? statusIcon(node().status)} size={16} />
                  </span>
                  <div>
                    <strong>{node().title}</strong>
                    <Show when={node().subtitle}>
                      <span>{node().subtitle}</span>
                    </Show>
                  </div>
                  <span class={`flow-status ${node().status}`}>
                    {t(`flow.status.${node().status}`)}
                  </span>
                </div>
                <button
                  class="icon-button"
                  onClick={() => {
                    setPinned(null);
                    setHovered(null);
                  }}
                  aria-label={t("common.close")}
                >
                  <Icon name="x" size={15} />
                </button>
              </div>
              <div class="flow-detail-meta">
                <Show when={node().at}>
                  <span>{dateTime(node().at!)}</span>
                </Show>
                <Show when={node().duration_secs !== null && node().duration_secs !== undefined}>
                  <span>{t("flow.duration")}: {duration(node().duration_secs!)}</span>
                </Show>
              </div>
              <Show when={(node().metrics?.length ?? 0) > 0}>
                <div class="flow-detail-metrics">
                  <For each={node().metrics ?? []}>
                    {(metric) => (
                      <div class={`flow-detail-metric ${metric.tone ?? ""}`}>
                        <span>{metric.label}</span>
                        <b>{metric.value}</b>
                      </div>
                    )}
                  </For>
                </div>
              </Show>
              <Show when={node().details !== undefined && node().details !== null}>
                <JsonView value={node().details} label={t("flow.details")} />
              </Show>
            </>
          )}
        </Show>
      </div>
    </div>
  );
}

function statusIcon(status: FlowStatus): string {
  switch (status) {
    case "success":
      return "check";
    case "failed":
      return "x";
    case "running":
      return "activity";
    case "pending":
      return "clock";
    case "warning":
      return "alert";
    default:
      return "info";
  }
}

export function duration(seconds: number): string {
  if (seconds < 1) return "<1s";
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)}s`;
  if (seconds < 3600) {
    const minutes = Math.floor(seconds / 60);
    const remainder = Math.round(seconds % 60);
    return `${minutes}m ${remainder}s`;
  }
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.round((seconds % 3600) / 60);
  return `${hours}h ${minutes}m`;
}
