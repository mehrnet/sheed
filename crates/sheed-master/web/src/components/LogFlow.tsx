import { Show, createMemo } from "solid-js";
import {
  FlowGraph,
  type FlowEdge,
  type FlowMetric,
  type FlowNode,
  type FlowStatus,
} from "./FlowGraph";
import { humanLabel } from "./JsonView";
import { Icon } from "./Icon";
import type { JournalEntry, Manifest } from "../types";
import { dateTime, num, t, tOr } from "../i18n";

export function LogFlow(props: { entry: JournalEntry; manifest: Manifest; trace?: JournalEntry[] }) {
  const context = () => asRecord(props.entry.context);
  const input = () => asRecord(context().input);
  const preview = () => asRecord(context().preview);
  const result = () => asRecord(context().result);
  const error = () => context().error;
  const actionTitle = () => {
    const action = props.manifest.actions.find((item) => item.id === props.entry.source_id);
    return action
      ? tOr(`actions.${action.id}.title`, action.title)
      : props.entry.source_id ?? props.entry.message;
  };
  const status = () => actionStatus(props.entry);

  const nodes = createMemo<FlowNode[]>(() => {
    const items: FlowNode[] = [];
    const hasInput = Object.keys(input()).length > 0;
    const hasPreview = Object.keys(preview()).length > 0;
    const hasResult = Object.keys(result()).length > 0;
    const hasError = typeof error() === "string";
    let column = 0;
    items.push({
      id: "trigger",
      title: props.entry.actor ?? t("flow.system"),
      subtitle: t("flow.trigger"),
      status: "idle",
      at: props.entry.created_at,
      metrics: [
        {
          label: t("logs.source"),
          value: tOr(`logs.source.${props.entry.source}`, props.entry.source),
        },
        {
          label: t("logs.level"),
          value: tOr(`logs.level.${props.entry.level}`, props.entry.level),
        },
      ],
      details: {
        actor: props.entry.actor,
        source: props.entry.source,
        source_id: props.entry.source_id,
        level: props.entry.level,
        message: props.entry.message,
      },
      column: column++,
      row: 0,
      icon: "user",
    });

    if (hasInput) {
      items.push({
        id: "input",
        title: t("flow.input"),
        subtitle: props.entry.source_id ?? "",
        status: "idle",
        metrics: inputMetrics(input()),
        details: input(),
        column: column++,
        row: 0,
        icon: "list",
      });
    }

    items.push({
      id: "action",
      title: actionTitle(),
      subtitle: props.entry.message,
      status: status(),
      at: props.entry.created_at,
      details: props.entry.context,
      column: column++,
      row: 0,
      icon: "activity",
    });

    if (hasPreview) {
      items.push({
        id: "outcome",
        title: t("flow.proposedResult"),
        subtitle: String(preview().summary ?? ""),
        status: "proposed",
        metrics: previewMetrics(preview()),
        details: preview(),
        column: column++,
        row: 0,
        icon: "eye",
      });
    } else if (hasError) {
      items.push({
        id: "outcome",
        title: t("flow.error"),
        subtitle: String(error()),
        status: "failed",
        metrics: [{ label: t("flow.error"), value: String(error()), tone: "danger" }],
        details: { error: error() },
        column: column++,
        row: 0,
        icon: "alert",
      });
    } else if (hasResult) {
      items.push({
        id: "outcome",
        title: t("flow.result"),
        status: "success",
        metrics: resultMetrics(result()),
        details: result(),
        column: column++,
        row: 0,
        icon: "check",
      });
    }
    const traceEntries = (props.trace ?? []).slice(0, 20);
    for (const [index, entry] of traceEntries.entries()) {
      const traceContext = asRecord(entry.context);
      const kind = typeof traceContext.kind === "string" ? traceContext.kind : null;
      const subscriptionId =
        typeof traceContext.subscription_id === "number"
          ? traceContext.subscription_id
          : null;
      const nodeId = typeof traceContext.node_id === "string" ? traceContext.node_id : null;
      const requestId =
        typeof traceContext.request_id === "string" ? traceContext.request_id : null;
      const metrics: FlowMetric[] = [];
      if (kind) metrics.push({ label: t("flow.kind"), value: kind });
      if (subscriptionId !== null) {
        metrics.push({ label: t("subscription.title"), value: `#${subscriptionId}` });
      }
      if (requestId) {
        metrics.push({ label: t("logs.requestId"), value: shortId(requestId) });
      }
      items.push({
        id: `trace-${entry.log_id}`,
        title: entry.message,
        subtitle: nodeId
          ? shortId(nodeId)
          : tOr(`logs.source.${entry.source}`, entry.source),
        status:
          entry.status === "failure" || entry.level === "error"
            ? "failed"
            : entry.level === "warn"
              ? "warning"
              : "success",
        at: entry.created_at,
        details: traceContext,
        metrics: metrics.length > 0 ? metrics : undefined,
        column: column + index,
        row: 0,
        icon: entry.source === "node" ? "server" : "route",
      });
    }
    return items;
  });

  const edges = createMemo<FlowEdge[]>(() => {
    const items = nodes();
    return items.slice(1).map((node, index) => ({
      id: `edge-${index}`,
      from: items[index].id,
      to: node.id,
      status: node.status,
    }));
  });

  return (
    <section class="log-flow">
      <FlowGraph
        nodes={nodes()}
        edges={edges()}
        highlight="action"
        emptyLabel={t("flow.empty")}
      />
    </section>
  );
}

function actionStatus(entry: JournalEntry): FlowStatus {
  switch (entry.status) {
    case "success":
      return "success";
    case "failure":
    case "denied":
      return "failed";
    case "preview":
      return "preview";
    case "running":
      return "running";
    case "draining":
    case "stopped":
      return "warning";
    case "firing":
      return "warning";
    default:
      break;
  }
  switch (entry.message) {
    case "Action previewed":
      return "preview";
    case "Action completed":
      return "success";
    case "Action failed":
      return "failed";
    case "Action started":
      return "running";
    default:
      return entry.level === "error" ? "failed" : entry.level === "warn" ? "warning" : "idle";
  }
}

function inputMetrics(input: Record<string, unknown>): FlowMetric[] | undefined {
  const metrics: FlowMetric[] = [];
  if (typeof input.subscription_id === "number") {
    metrics.push({ label: t("subscription.title"), value: `#${input.subscription_id}` });
  }
  if (typeof input.centi === "number") {
    metrics.push({ label: t("flow.amount"), value: money(input.centi) });
  }
  if (typeof input.node_id === "string") {
    metrics.push({ label: t("nodes.colNode"), value: shortId(input.node_id) });
  }
  if (Array.isArray(input.node_ids)) {
    metrics.push({ label: t("subscription.assignedNodes"), value: String(input.node_ids.length) });
  }
  if (typeof input.devices === "number") {
    metrics.push({ label: t("subscription.activeDevices"), value: num(input.devices) });
  }
  if (typeof input.job_id === "number") {
    metrics.push({ label: t("flow.job"), value: `#${input.job_id}` });
  }
  return metrics.length > 0 ? metrics : undefined;
}

function previewMetrics(preview: Record<string, unknown>): FlowMetric[] | undefined {
  const changes = Array.isArray(preview.changes) ? preview.changes : [];
  const metrics: FlowMetric[] = [];
  for (const change of changes.slice(0, 3)) {
    const item = asRecord(change);
    const field = String(item.field ?? "");
    if (!field) continue;
    metrics.push({
      label: humanLabel(field),
      value: `${formatValue(field, item.before)} → ${formatValue(field, item.after)}`,
    });
  }
  return metrics.length > 0 ? metrics : undefined;
}

function resultMetrics(result: Record<string, unknown>): FlowMetric[] | undefined {
  const metrics: FlowMetric[] = [];
  if (typeof result.credited_centi === "number") {
    metrics.push({ label: t("flow.credited"), value: money(result.credited_centi), tone: "ok" });
  }
  if (typeof result.debited_centi === "number") {
    metrics.push({ label: t("flow.debited"), value: money(result.debited_centi) });
  }
  if (typeof result.balance_centi === "number") {
    metrics.push({ label: t("flow.balance"), value: money(result.balance_centi) });
  }
  if (typeof result.devices === "number") {
    metrics.push({ label: t("subscription.activeDevices"), value: num(result.devices) });
  }
  if (typeof result.package_id === "number") {
    metrics.push({ label: t("flow.package"), value: `#${result.package_id}` });
  }
  if (typeof result.node_id === "string") {
    metrics.push({ label: t("nodes.colNode"), value: shortId(result.node_id) });
  }
  if (typeof result.revoked === "boolean") {
    metrics.push({
      label: t("nodes.colStatus"),
      value: result.revoked ? t("nodes.revoked") : t("nodes.active"),
      tone: result.revoked ? "danger" : "ok",
    });
  }
  if (typeof result.outcome === "string") {
    metrics.push({ label: t("flow.outcome"), value: result.outcome });
  }
  if (Array.isArray(result.added)) {
    metrics.push({ label: t("routing.added"), value: String(result.added.length), tone: "ok" });
  }
  if (Array.isArray(result.removed)) {
    metrics.push({ label: t("routing.removed"), value: String(result.removed.length) });
  }
  if (typeof result.notified === "boolean") {
    metrics.push({
      label: t("routing.notified"),
      value: result.notified ? t("json.yes") : t("json.no"),
      tone: result.notified ? "ok" : "warn",
    });
  }
  if (typeof result.job_id === "number") {
    metrics.push({ label: t("flow.job"), value: `#${result.job_id}` });
  }
  return metrics.length > 0 ? metrics.slice(0, 3) : undefined;
}

function formatValue(field: string, value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "boolean") return value ? t("json.yes") : t("json.no");
  if (typeof value === "number") {
    if (field.endsWith("_centi") || field === "centi") return money(value);
    if (field.endsWith("_bytes") || field === "bytes") return num(value);
    return num(value);
  }
  if (Array.isArray(value)) return value.length > 0 ? value.join(", ") : "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function money(centi: number): string {
  return (centi / 100).toFixed(2);
}

function shortId(value: string): string {
  return value.length > 12 ? `${value.slice(0, 8)}…${value.slice(-3)}` : value;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}
