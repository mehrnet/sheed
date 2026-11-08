import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
  type JSX,
} from "solid-js";
import { Icon } from "./Icon";
import { FlowNodeModal } from "./FlowNodeModal";
import { dateTime, num, t } from "../i18n";
import { humanLabel } from "./JsonView";

export type FlowStatus =
  | "pending"
  | "running"
  | "success"
  | "failed"
  | "warning"
  | "preview"
  | "proposed"
  | "idle";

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

const NODE_W = 13;
const NODE_H = 7;
const GAP_X = 2.75;
const GAP_Y = 1.125;
const PAD = 1;
const ZOOM_LEVELS = [0.35, 0.5, 0.67, 0.8, 0.9, 1, 1.1, 1.25, 1.5, 1.75, 2, 2.5];
const MIN_READABLE_ZOOM = 0.8;
let nextGraph = 1;

export function FlowGraph(props: {
  nodes: FlowNode[];
  edges: FlowEdge[];
  emptyLabel?: string;
  highlight?: string;
  actions?: JSX.Element;
}) {
  const [hovered, setHovered] = createSignal<FlowNode | null>(null);
  const [activeNode, setActiveNode] = createSignal<FlowNode | null>(null);
  const [viewportSize, setViewportSize] = createSignal({ width: 0, height: 0 });
  const [zoomIndex, setZoomIndex] = createSignal(5);
  const [dragging, setDragging] = createSignal(false);
  const markerId = `flow-arrow-${nextGraph++}`;
  let viewportRef: HTMLDivElement | undefined;
  let fitted = false;
  let userAdjusted = false;
  let lastNodeCount = -1;

  const layout = createMemo(() => {
    const byColumn = new Map<number, FlowNode[]>();
    for (const node of props.nodes) {
      const column = node.column ?? 0;
      const list = byColumn.get(column) ?? [];
      list.push(node);
      byColumn.set(column, list);
    }

    let maxColumn = 0;
    let maxRows = 0;
    const columns: FlowNode[][] = [];
    for (const [column, list] of byColumn) {
      maxColumn = Math.max(maxColumn, column);
      list.sort((a, b) => (a.row ?? 0) - (b.row ?? 0));
      maxRows = Math.max(maxRows, list.length);
      columns[column] = list;
    }
    const normalized: FlowNode[][] = [];
    for (let index = 0; index <= maxColumn; index += 1) {
      normalized.push(columns[index] ?? []);
    }

    const positions = new Map<string, { x: number; y: number; node: FlowNode }>();
    normalized.forEach((list, column) => {
      list.forEach((node, row) => {
        positions.set(node.id, {
          x: PAD + column * (NODE_W + GAP_X),
          y: PAD + row * (NODE_H + GAP_Y),
          node,
        });
      });
    });

    const width = PAD * 2 + normalized.length * NODE_W + Math.max(0, normalized.length - 1) * GAP_X;
    const height = PAD * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * GAP_Y;
    return { columns: normalized, positions, width, height, rows: maxRows };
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
      const dx = Math.max(2.75, Math.abs(x2 - x1) / 2);
      const forward = x2 >= x1;
      const c1 = forward ? x1 + dx : x1 - dx;
      const c2 = forward ? x2 - dx : x2 + dx;
      return [
        {
          edge,
          path: `M ${x1} ${y1} C ${c1} ${y1}, ${c2} ${y2}, ${x2} ${y2}`,
          labelX: (x1 + x2) / 2,
          labelY: (y1 + y2) / 2 - 0.625,
        },
      ];
    }),
  );

  const zoomPercent = () => Math.round(ZOOM_LEVELS[zoomIndex()] * 100);

  function rootRem(): number {
    return parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
  }

  function centerScroll() {
    const viewport = viewportRef;
    if (!viewport) return;
    requestAnimationFrame(() => {
      viewport.scrollLeft = Math.max(0, (viewport.scrollWidth - viewport.clientWidth) / 2);
      viewport.scrollTop = Math.max(0, (viewport.scrollHeight - viewport.clientHeight) / 2);
    });
  }

  function fit() {
    const viewport = viewportRef;
    if (!viewport) return;
    const graph = layout();
    const rem = rootRem();
    const availableWidth = viewport.clientWidth - 2 * rem;
    const availableHeight = viewport.clientHeight - 2 * rem;
    const maxScale = Math.min(
      availableWidth / (graph.width * rem),
      availableHeight / (graph.height * rem),
    );
    let index = 0;
    for (let candidate = 0; candidate < ZOOM_LEVELS.length; candidate += 1) {
      if (ZOOM_LEVELS[candidate] <= maxScale) index = candidate;
    }
    if (ZOOM_LEVELS[index] < MIN_READABLE_ZOOM) {
      const readable = ZOOM_LEVELS.findIndex((level) => level >= MIN_READABLE_ZOOM);
      index = readable >= 0 ? readable : ZOOM_LEVELS.length - 1;
    }
    setZoomIndex(index);
    fitted = true;
    userAdjusted = false;
    centerScroll();
  }

  function zoomTo(index: number, clientX?: number, clientY?: number) {
    const viewport = viewportRef;
    if (!viewport) return;
    const next = Math.min(ZOOM_LEVELS.length - 1, Math.max(0, index));
    if (next === zoomIndex()) return;
    const rect = viewport.getBoundingClientRect();
    const localX = clientX !== undefined ? clientX - rect.left : rect.width / 2;
    const localY = clientY !== undefined ? clientY - rect.top : rect.height / 2;
    const ratioX = (viewport.scrollLeft + localX) / Math.max(1, viewport.scrollWidth);
    const ratioY = (viewport.scrollTop + localY) / Math.max(1, viewport.scrollHeight);
    setZoomIndex(next);
    fitted = true;
    userAdjusted = true;
    requestAnimationFrame(() => {
      viewport.scrollLeft = ratioX * viewport.scrollWidth - localX;
      viewport.scrollTop = ratioY * viewport.scrollHeight - localY;
    });
  }

  function zoomBy(delta: number) {
    zoomTo(zoomIndex() + delta);
  }

  const pointers = new Map<number, { x: number; y: number }>();
  let panStart = { x: 0, y: 0, left: 0, top: 0 };
  let pinchStart = { distance: 0, zoom: 5, cx: 0, cy: 0 };

  function onPointerDown(event: PointerEvent) {
    const target = event.target as HTMLElement;
    if (target.closest(".flow-node, .flow-controls")) return;
    userAdjusted = true;
    (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
    pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (pointers.size === 1) {
      setDragging(true);
      panStart = {
        x: event.clientX,
        y: event.clientY,
        left: viewportRef?.scrollLeft ?? 0,
        top: viewportRef?.scrollTop ?? 0,
      };
    } else if (pointers.size === 2) {
      setDragging(false);
      const [a, b] = [...pointers.values()];
      pinchStart = {
        distance: Math.hypot(a.x - b.x, a.y - b.y),
        zoom: zoomIndex(),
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
      if (pinchStart.distance <= 0) return;
      const targetScale = ZOOM_LEVELS[pinchStart.zoom] * (distance / pinchStart.distance);
      let nearest = 0;
      for (let index = 0; index < ZOOM_LEVELS.length; index += 1) {
        if (
          Math.abs(ZOOM_LEVELS[index] - targetScale) <
          Math.abs(ZOOM_LEVELS[nearest] - targetScale)
        ) {
          nearest = index;
        }
      }
      zoomTo(nearest, pinchStart.cx, pinchStart.cy);
    } else if (dragging()) {
      const viewport = viewportRef;
      if (!viewport) return;
      viewport.scrollLeft = panStart.left - (event.clientX - panStart.x);
      viewport.scrollTop = panStart.top - (event.clientY - panStart.y);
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
        left: viewportRef?.scrollLeft ?? 0,
        top: viewportRef?.scrollTop ?? 0,
      };
    }
    if (pointers.size < 2) pinchStart.distance = 0;
  }

  function showSummary(node: FlowNode) {
    setHovered(node);
  }

  function openDetails(node: FlowNode) {
    setHovered(null);
    setActiveNode(node);
  }

  onMount(() => {
    const element = viewportRef;
    if (!element) return;
    const measure = () => {
      setViewportSize({ width: element.clientWidth, height: element.clientHeight });
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      zoomTo(zoomIndex() + (event.deltaY < 0 ? 1 : -1), event.clientX, event.clientY);
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    onCleanup(() => {
      observer.disconnect();
      element.removeEventListener("wheel", onWheel);
    });
  });

  createEffect(() => {
    const count = props.nodes.length;
    const viewport = viewportSize();
    layout();
    if (viewport.width > 0 && (!fitted || (count !== lastNodeCount && !userAdjusted))) {
      fit();
    }
    lastNodeCount = count;
  });

  if (props.nodes.length === 0) {
    return <div class="flow-empty">{props.emptyLabel ?? t("flow.empty")}</div>;
  }

  return (
    <div class="flow-graph">
      <div class="flow-toolbar">
        <span class="flow-gesture-hint">{t("flow.gestureHint")}</span>
        <div class="flow-toolbar-actions">
          {props.actions}
          <div class="flow-controls">
          <button
            type="button"
            class="flow-control-button"
            onClick={() => zoomBy(-1)}
            aria-label={t("flow.zoomOut")}
            title={t("flow.zoomOut")}
          >
            <Icon name="minus" size={14} />
          </button>
          <span class="flow-zoom-value">{zoomPercent()}%</span>
          <button
            type="button"
            class="flow-control-button"
            onClick={() => zoomBy(1)}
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
      </div>

      <div
        class={`flow-viewport flow-rows-${Math.min(layout().rows, 4)} ${
          dragging() ? "dragging" : ""
        }`}
        ref={viewportRef}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <div class={`flow-canvas flow-zoom-${zoomIndex()}`}>
          <svg
            class="flow-edges"
            viewBox={`0 0 ${layout().width} ${layout().height}`}
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <defs>
              <marker
                id={markerId}
                viewBox="0 0 1 1"
                refX="0.9"
                refY="0.5"
                markerWidth="0.4375"
                markerHeight="0.4375"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 1 0.5 L 0 1 z" fill="currentColor" />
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
            <For each={paths()}>
              {(entry) => (
                <Show when={entry.edge.label || entry.edge.metrics?.length}>
                  <text
                    class={`flow-edge-label-text ${entry.edge.status ?? "idle"}`}
                    x={entry.labelX}
                    y={entry.labelY}
                    text-anchor="middle"
                    font-size="0.5938"
                  >
                    {entry.edge.label}
                    <Show when={entry.edge.metrics?.[0]}>
                      {(metric) => (
                        <tspan
                          class="flow-edge-label-metric"
                          x={entry.labelX}
                          dy="0.75rem"
                          font-size="0.5625"
                        >
                          {metric().label}: {metric().value}
                        </tspan>
                      )}
                    </Show>
                  </text>
                </Show>
              )}
            </For>
          </svg>

          <For each={layout().columns}>
            {(column) => (
              <div class="flow-column">
                <For each={column}>
                  {(node) => (
                    <button
                      type="button"
                      class={`flow-node ${node.status} ${
                        props.highlight === node.id ? "highlighted" : ""
                      } ${hovered()?.id === node.id ? "flow-node-hovered" : ""}`}
                      onMouseEnter={() => showSummary(node)}
                      onMouseLeave={() => setHovered(null)}
                      onFocus={() => showSummary(node)}
                      onBlur={() => setHovered(null)}
                      onClick={() => openDetails(node)}
                    >
                      <span class="flow-node-top">
                        <span class={`flow-node-icon ${node.status}`}>
                          <Icon name={node.icon ?? flowStatusIcon(node.status)} size={15} />
                        </span>
                        <span class="flow-node-copy">
                          <strong>{node.title}</strong>
                          <Show when={node.subtitle}>
                            <span>{node.subtitle}</span>
                          </Show>
                        </span>
                      </span>
                      <span class="flow-node-meta">
                        <span class={`flow-status ${node.status}`}>
                          {t(`flow.status.${node.status}`)}
                        </span>
                        <Show when={node.at}>
                          <span>{dateTime(node.at!)}</span>
                        </Show>
                        <Show when={node.duration_secs !== null && node.duration_secs !== undefined}>
                          <span>{duration(node.duration_secs!)}</span>
                        </Show>
                      </span>
                      <Show when={node.metrics && node.metrics.length > 0}>
                        <span class="flow-node-metrics">
                          <For each={(node.metrics ?? []).slice(0, 3)}>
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
            )}
          </For>
        </div>
      </div>

      <Show when={hovered()}>
        {(node) => (
          <div class="flow-popover" role="tooltip">
            <div class="flow-popover-head">
              <span class="flow-popover-label">{t("flow.details")}</span>
              <strong>{node().title}</strong>
            </div>
            <Show
              when={previewFields(node().details).length > 0}
              fallback={<div class="flow-popover-empty">{t("flow.noDetails")}</div>}
            >
              <div class="flow-popover-fields">
                <For each={previewFields(node().details)}>
                  {(field) => (
                    <div class="flow-popover-field">
                      <span>{field.label}</span>
                      <b>{field.value}</b>
                    </div>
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

function previewFields(details: unknown): Array<{ label: string; value: string }> {
  if (!details || typeof details !== "object") return [];
  const fields: Array<{ label: string; value: string }> = [];
  for (const [key, value] of Object.entries(details as Record<string, unknown>)) {
    if (value && typeof value === "object" && !Array.isArray(value)) {
      for (const [childKey, childValue] of Object.entries(value as Record<string, unknown>)) {
        fields.push({
          label: `${humanLabel(key)} · ${humanLabel(childKey)}`,
          value: previewValue(childValue),
        });
        if (fields.length >= 5) return fields;
      }
    } else {
      fields.push({ label: humanLabel(key), value: previewValue(value) });
      if (fields.length >= 5) return fields;
    }
  }
  return fields;
}

function previewValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "boolean") return value ? t("json.yes") : t("json.no");
  if (typeof value === "number") return num(value);
  if (Array.isArray(value)) return `${value.length} item(s)`;
  if (typeof value === "object") return `${Object.keys(value).length} field(s)`;
  const text = String(value);
  return text.length > 72 ? `${text.slice(0, 69)}…` : text;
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
    case "preview":
      return "eye";
    case "proposed":
      return "eye";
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
