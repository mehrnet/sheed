import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
} from "solid-js";
import { Icon } from "./Icon";
import { FlowNodeModal } from "./FlowNodeModal";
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
const MIN_SCALE = 0.35;
const MAX_SCALE = 2.5;
let nextGraph = 1;

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

export function FlowGraph(props: {
  nodes: FlowNode[];
  edges: FlowEdge[];
  emptyLabel?: string;
  highlight?: string;
}) {
  const [hovered, setHovered] = createSignal<FlowNode | null>(null);
  const [pointer, setPointer] = createSignal({ x: 0, y: 0 });
  const [activeNode, setActiveNode] = createSignal<FlowNode | null>(null);
  const [viewportSize, setViewportSize] = createSignal({ width: 0, height: 0 });
  const [scale, setScale] = createSignal(1);
  const [offset, setOffset] = createSignal({ x: 0, y: 0 });
  const [dragging, setDragging] = createSignal(false);
  const markerId = `flow-arrow-${nextGraph++}`;
  let viewportRef: HTMLDivElement | undefined;
  let fitted = false;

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
    return {
      positions,
      width: Math.max(width, NODE_W + PAD * 2),
      height: Math.max(height, NODE_H + PAD * 2),
    };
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
      return [
        {
          edge,
          path: `M ${x1} ${y1} C ${c1} ${y1}, ${c2} ${y2}, ${x2} ${y2}`,
          labelX: (x1 + x2) / 2,
          labelY: (y1 + y2) / 2 - 10,
        },
      ];
    }),
  );

  const viewportHeight = () => Math.min(Math.max(layout().height + 64, 360), 520);

  const popoverX = () => Math.min(pointer().x + 14, window.innerWidth - 300);
  const popoverY = () => Math.min(pointer().y + 14, window.innerHeight - 240);

  function fit() {
    const viewport = viewportSize();
    const graph = layout();
    if (viewport.width <= 0 || viewport.height <= 0) return;
    const next = clamp(
      Math.min((viewport.width - 32) / graph.width, (viewport.height - 32) / graph.height),
      MIN_SCALE,
      1,
    );
    setScale(next);
    setOffset({
      x: (viewport.width - graph.width * next) / 2,
      y: (viewport.height - graph.height * next) / 2,
    });
    fitted = true;
  }

  function zoomAt(clientX: number, clientY: number, factor: number) {
    if (!viewportRef) return;
    const rect = viewportRef.getBoundingClientRect();
    const px = clientX - rect.left;
    const py = clientY - rect.top;
    const oldScale = scale();
    const nextScale = clamp(oldScale * factor, MIN_SCALE, MAX_SCALE);
    const ratio = nextScale / oldScale;
    const current = offset();
    setOffset({
      x: px - (px - current.x) * ratio,
      y: py - (py - current.y) * ratio,
    });
    setScale(nextScale);
    fitted = true;
  }

  function zoomCenter(factor: number) {
    if (!viewportRef) return;
    const rect = viewportRef.getBoundingClientRect();
    zoomAt(rect.left + rect.width / 2, rect.top + rect.height / 2, factor);
  }

  const pointers = new Map<number, { x: number; y: number }>();
  let panStart = { x: 0, y: 0, ox: 0, oy: 0 };
  let pinchStart = { distance: 0, scale: 1, ox: 0, oy: 0, cx: 0, cy: 0 };

  function onPointerDown(event: PointerEvent) {
    const target = event.target as HTMLElement;
    if (target.closest(".flow-node, .flow-controls")) return;
    (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
    pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (pointers.size === 1) {
      setDragging(true);
      panStart = {
        x: event.clientX,
        y: event.clientY,
        ox: offset().x,
        oy: offset().y,
      };
    } else if (pointers.size === 2) {
      setDragging(false);
      const [a, b] = [...pointers.values()];
      pinchStart = {
        distance: Math.hypot(a.x - b.x, a.y - b.y),
        scale: scale(),
        ox: offset().x,
        oy: offset().y,
        cx: (a.x + b.x) / 2,
        cy: (a.y + b.y) / 2,
      };
    }
  }

  function onPointerMove(event: PointerEvent) {
    if (!pointers.has(event.pointerId)) return;
    pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (pointers.size >= 2) {
      const [a, b] = [...pointers.values()];
      const distance = Math.hypot(a.x - b.x, a.y - b.y);
      if (pinchStart.distance <= 0 || !viewportRef) return;
      const nextScale = clamp(
        pinchStart.scale * (distance / pinchStart.distance),
        MIN_SCALE,
        MAX_SCALE,
      );
      const rect = viewportRef.getBoundingClientRect();
      const cx = pinchStart.cx - rect.left;
      const cy = pinchStart.cy - rect.top;
      const ratio = nextScale / pinchStart.scale;
      setOffset({
        x: cx - (cx - pinchStart.ox) * ratio,
        y: cy - (cy - pinchStart.oy) * ratio,
      });
      setScale(nextScale);
      fitted = true;
    } else if (dragging()) {
      setOffset({
        x: panStart.ox + event.clientX - panStart.x,
        y: panStart.oy + event.clientY - panStart.y,
      });
    }
  }

  function onPointerUp(event: PointerEvent) {
    pointers.delete(event.pointerId);
    if (pointers.size === 0) {
      setDragging(false);
    } else if (pointers.size === 1) {
      const [remaining] = [...pointers.values()];
      setDragging(true);
      panStart = {
        x: remaining.x,
        y: remaining.y,
        ox: offset().x,
        oy: offset().y,
      };
    }
    if (pointers.size < 2) pinchStart.distance = 0;
  }

  function showSummary(node: FlowNode, event: MouseEvent) {
    setHovered(node);
    setPointer({ x: event.clientX, y: event.clientY });
  }

  function focusSummary(node: FlowNode, element: HTMLElement) {
    const rect = element.getBoundingClientRect();
    setHovered(node);
    setPointer({ x: rect.right, y: rect.top + rect.height / 2 });
  }

  function openDetails(node: FlowNode) {
    setHovered(null);
    setActiveNode(node);
  }

  onMount(() => {
    const element = viewportRef;
    if (!element) return;
    const measure = () => {
      const rect = element.getBoundingClientRect();
      setViewportSize({ width: rect.width, height: rect.height });
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      zoomAt(event.clientX, event.clientY, event.deltaY < 0 ? 1.1 : 0.9);
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    onCleanup(() => {
      observer.disconnect();
      element.removeEventListener("wheel", onWheel);
    });
  });

  createEffect(() => {
    const viewport = viewportSize();
    layout();
    if (!fitted && viewport.width > 0) fit();
  });

  if (props.nodes.length === 0) {
    return <div class="flow-empty">{props.emptyLabel ?? t("flow.empty")}</div>;
  }

  return (
    <div class="flow-graph">
      <div class="flow-toolbar">
        <span class="flow-gesture-hint">{t("flow.gestureHint")}</span>
        <div class="flow-controls">
          <button
            type="button"
            class="flow-control-button"
            onClick={() => zoomCenter(0.9)}
            aria-label={t("flow.zoomOut")}
            title={t("flow.zoomOut")}
          >
            <Icon name="minus" size={14} />
          </button>
          <span class="flow-zoom-value">{Math.round(scale() * 100)}%</span>
          <button
            type="button"
            class="flow-control-button"
            onClick={() => zoomCenter(1.1)}
            aria-label={t("flow.zoomIn")}
            title={t("flow.zoomIn")}
          >
            <Icon name="plus" size={14} />
          </button>
          <button
            type="button"
            class="flow-control-button"
            onClick={fit}
            aria-label={t("flow.fit")}
            title={t("flow.fit")}
          >
            <Icon name="refresh" size={13} />
          </button>
        </div>
      </div>

      <div
        class={`flow-viewport ${dragging() ? "dragging" : ""}`}
        ref={viewportRef}
        style={{ height: `${viewportHeight()}px` }}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <div
          class="flow-canvas"
          style={{
            width: `${layout().width}px`,
            height: `${layout().height}px`,
            transform: `translate(${offset().x}px, ${offset().y}px) scale(${scale()})`,
          }}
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
                  props.highlight === position.node.id ? "highlighted" : ""
                }`}
                style={{
                  left: `${position.x}px`,
                  top: `${position.y}px`,
                  width: `${NODE_W}px`,
                }}
                onMouseEnter={(event) => showSummary(position.node, event)}
                onMouseMove={(event) => showSummary(position.node, event)}
                onMouseLeave={() => setHovered(null)}
                onFocus={(event) => focusSummary(position.node, event.currentTarget)}
                onBlur={() => setHovered(null)}
                onClick={() => openDetails(position.node)}
              >
                <span class="flow-node-top">
                  <span class={`flow-node-icon ${position.node.status}`}>
                    <Icon name={position.node.icon ?? flowStatusIcon(position.node.status)} size={15} />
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

      <Show when={hovered()}>
        {(node) => (
          <div
            class="flow-popover"
            style={{ left: `${popoverX()}px`, top: `${popoverY()}px` }}
            role="tooltip"
          >
            <div class="flow-popover-head">
              <span class={`flow-node-icon ${node().status}`}>
                <Icon name={node().icon ?? flowStatusIcon(node().status)} size={15} />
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
            <div class="flow-popover-meta">
              <Show when={node().at}>
                <span>{dateTime(node().at!)}</span>
              </Show>
              <Show when={node().duration_secs !== null && node().duration_secs !== undefined}>
                <span>{t("flow.duration")}: {duration(node().duration_secs!)}</span>
              </Show>
            </div>
            <Show when={(node().metrics?.length ?? 0) > 0}>
              <div class="flow-popover-metrics">
                <For each={node().metrics ?? []}>
                  {(metric) => (
                    <span class={`flow-metric ${metric.tone ?? ""}`}>
                      {metric.label}: <b>{metric.value}</b>
                    </span>
                  )}
                </For>
              </div>
            </Show>
            <div class="flow-popover-hint">{t("flow.summaryHint")}</div>
          </div>
        )}
      </Show>

      <Show when={activeNode()}>
        {(node) => <FlowNodeModal node={node()} onClose={() => setActiveNode(null)} />}
      </Show>
    </div>
  );
}

export function flowStatusIcon(status: FlowStatus): string {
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
  const ms = Math.round(seconds * 1000);
  if (ms < 60_000) return `${ms.toLocaleString()} ms`;
  const total = Math.round(ms / 1000);
  const minutes = Math.floor(total / 60);
  const remainder = total % 60;
  if (minutes < 60) return `${minutes}m ${remainder}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}
