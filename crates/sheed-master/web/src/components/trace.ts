import type { JournalEntry } from "../types";
import { t, tOr } from "../i18n";
import type { FlowMetric, FlowNode } from "./FlowGraph";

/** Build trace nodes, grouping repeated dispatch/node steps when there are many. */
export function traceNodes(entries: JournalEntry[], startColumn: number): FlowNode[] {
  const sorted = [...entries].sort((left, right) => left.log_id - right.log_id);
  if (sorted.length <= 8) {
    return sorted.map((entry, index) => singleNode(entry, startColumn + index));
  }

  const groups = new Map<
    string,
    { entry: JournalEntry; count: number; nodes: Set<string> }
  >();
  for (const entry of sorted) {
    const context = asRecord(entry.context);
    const kind = typeof context.kind === "string" ? context.kind : "";
    const key = `${entry.message}|${kind}`;
    const group = groups.get(key) ?? { entry, count: 0, nodes: new Set<string>() };
    group.count += 1;
    if (typeof context.node_id === "string") group.nodes.add(context.node_id);
    groups.set(key, group);
  }

  return [...groups.values()].map((group, index) => {
    const context = asRecord(group.entry.context);
    const kind = typeof context.kind === "string" ? context.kind : null;
    const requestId =
      typeof context.request_id === "string" ? context.request_id : null;
    const metrics: FlowMetric[] = [];
    if (kind) metrics.push({ label: t("flow.kind"), value: kind });
    metrics.push({ label: t("flow.dispatches"), value: String(group.count) });
    if (group.nodes.size > 0) {
      metrics.push({ label: t("flow.nodes"), value: String(group.nodes.size) });
    }
    return {
      id: `trace-group-${index}`,
      title: group.entry.message,
      subtitle: `${group.count} ${t("flow.dispatches")}`,
      status: status(group.entry),
      at: group.entry.created_at,
      details: {
        kind,
        count: group.count,
        nodes: [...group.nodes],
        request_id: requestId,
        entries: sorted
          .filter((entry) => entry.message === group.entry.message)
          .map((entry) => entry.context),
      },
      metrics: metrics.length > 0 ? metrics : undefined,
      column: startColumn + index,
      row: 0,
      icon: group.entry.source === "node" ? "server" : "route",
    };
  });
}

function singleNode(entry: JournalEntry, column: number): FlowNode {
  const context = asRecord(entry.context);
  const kind = typeof context.kind === "string" ? context.kind : null;
  const subscriptionId =
    typeof context.subscription_id === "number" ? context.subscription_id : null;
  const nodeId = typeof context.node_id === "string" ? context.node_id : null;
  const requestId =
    typeof context.request_id === "string" ? context.request_id : null;
  const metrics: FlowMetric[] = [];
  if (kind) metrics.push({ label: t("flow.kind"), value: kind });
  if (subscriptionId !== null) {
    metrics.push({ label: t("subscription.title"), value: `#${subscriptionId}` });
  }
  if (requestId) {
    metrics.push({ label: t("logs.requestId"), value: shortId(requestId) });
  }
  return {
    id: `trace-${entry.log_id}`,
    title: entry.message,
    subtitle: nodeId
      ? shortId(nodeId)
      : tOr(`logs.source.${entry.source}`, entry.source),
    status: status(entry),
    at: entry.created_at,
    details: context,
    metrics: metrics.length > 0 ? metrics : undefined,
    column,
    row: 0,
    icon: entry.source === "node" ? "server" : "route",
  };
}

function status(entry: JournalEntry): FlowNode["status"] {
  return entry.status === "failure" || entry.level === "error"
    ? "failed"
    : entry.level === "warn"
      ? "warning"
      : "success";
}

function shortId(value: string): string {
  return value.length > 12 ? `${value.slice(0, 8)}…${value.slice(-3)}` : value;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}
