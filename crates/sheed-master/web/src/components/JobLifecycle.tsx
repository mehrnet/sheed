import { Show, createMemo, createSignal, onMount } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Job, JobLog, JournalEntry, Manifest } from "../types";
import { Icon } from "./Icon";
import { ErrorPanel, Loading } from "./ui";
import {
  FlowGraph,
  duration,
  type FlowEdge,
  type FlowMetric,
  type FlowNode,
  type FlowStatus,
} from "./FlowGraph";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";

export function JobLifecycle(props: {
  jobId: number;
  entry: JournalEntry;
  manifest: Manifest;
  highlightLogId?: number;
  onReplayed: () => void;
}) {
  const [job, setJob] = createSignal<Job | null>(null);
  const [logs, setLogs] = createSignal<JobLog[]>([]);
  const [trace, setTrace] = createSignal<JournalEntry[]>([]);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [replaying, setReplaying] = createSignal(false);
  const replayAction = () => props.manifest.actions.find((action) => action.id === "jobs.replay");
  const lifecycleNodes = createMemo<FlowNode[]>(() => {
    const entries = logs();
    const currentJob = job();
    const items: FlowNode[] = [];
    if (currentJob) {
      const total =
        currentJob.finished_at !== null
          ? Math.max(0, currentJob.finished_at - currentJob.created_at)
          : null;
      const triggerMetrics: FlowMetric[] = [
        { label: t("jobs.attempts"), value: num(currentJob.attempts) },
        { label: t("jobs.replays"), value: num(currentJob.replay_count) },
      ];
      if (currentJob.request_id) {
        triggerMetrics.push({
          label: t("logs.requestId"),
          value: shortId(currentJob.request_id),
        });
      } else if (total !== null) {
        triggerMetrics.push({ label: t("flow.duration"), value: duration(total) });
      }
      items.push({
        id: "trigger",
        title: currentJob.requested_by ?? t("flow.system"),
        subtitle: `${t("flow.trigger")} · ${tOr(`job.kind.${currentJob.kind}`, currentJob.kind)}`,
        status: "idle",
        at: currentJob.created_at,
        metrics: triggerMetrics,
        details: {
          kind: currentJob.kind,
          status: currentJob.status,
          attempts: currentJob.attempts,
          replay_count: currentJob.replay_count,
          requested_by: currentJob.requested_by,
          request_id: currentJob.request_id,
          actor_ip: currentJob.actor_ip,
          user_agent: currentJob.user_agent,
          client_type: currentJob.client_type,
          client_version: currentJob.client_version,
        },
        column: 0,
        row: 0,
        icon: "user",
      });
    }
    const offset = currentJob ? 1 : 0;
    for (const [index, entry] of entries.entries()) {
      const previous = index > 0 ? entries[index - 1] : null;
      const key = logFlowKey(entry.message);
      const details: Record<string, unknown> = {};
      let metrics: FlowMetric[] | undefined;
      if (entry.message === "Job queued" && currentJob) {
        if (entry.context) details.context = entry.context;
        details.payload = currentJob.payload;
        metrics = payloadMetrics(currentJob.payload);
      } else if (entry.message === "Job applied" && currentJob) {
        if (currentJob.result !== null) details.result = currentJob.result;
        metrics = resultMetrics(currentJob.result);
      } else if (entry.message === "Job failed" && currentJob?.error) {
        details.error = currentJob.error;
        metrics = [{ label: t("jobs.failed"), value: currentJob.error, tone: "danger" }];
      } else if (entry.context) {
        details.context = entry.context;
      }
      items.push({
        id: `log-${entry.log_id}`,
        title: key ? tOr(key, entry.message) : entry.message,
        subtitle: tOr(`jobs.level.${entry.level}`, entry.level),
        status: logFlowStatus(entry.message, entry.level),
        at: entry.created_at,
        duration_secs: previous
          ? Math.max(0, entry.created_at - previous.created_at)
          : null,
        details: Object.keys(details).length > 0 ? details : undefined,
        metrics,
        column: index + offset,
        row: 0,
      });
    }
    const traceEntries = [...trace()]
      .sort((left, right) => left.log_id - right.log_id)
      .slice(0, 20);
    for (const [index, entry] of traceEntries.entries()) {
      const context = asRecord(entry.context);
      const kind = typeof context.kind === "string" ? context.kind : null;
      const subscriptionId =
        typeof context.subscription_id === "number" ? context.subscription_id : null;
      const requestId = typeof context.request_id === "string" ? context.request_id : null;
      const nodeId = typeof context.node_id === "string" ? context.node_id : null;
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
        details: context,
        metrics: metrics.length > 0 ? metrics : undefined,
        column: offset + entries.length + index,
        row: 0,
        icon: entry.source === "node" ? "server" : "route",
      });
    }
    return items;
  });
  const lifecycleEdges = createMemo<FlowEdge[]>(() => {
    const nodes = lifecycleNodes();
    return nodes.slice(1).map((node, index) => ({
      id: `edge-${index}`,
      from: nodes[index].id,
      to: node.id,
      status: node.status,
    }));
  });
  const canReplay = () => {
    const current = job();
    return (
      !!replayAction() &&
      !!current &&
      (current.status === "applied" || current.status === "failed")
    );
  };

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const response = await runAction<{ job: Job; logs: JobLog[]; trace?: JournalEntry[] }>(
        "jobs.get",
        { job_id: props.jobId },
      );
      setJob(response.job);
      setLogs(response.logs);
      setTrace(response.trace ?? []);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }

  async function replay() {
    setReplaying(true);
    setError(null);
    try {
      await runAction("jobs.replay", { job_id: props.jobId });
      showToast(t("jobs.replayed"), { duration: 2_500 });
      for (let attempt = 0; attempt < 20; attempt += 1) {
        await new Promise((resolve) => setTimeout(resolve, 250));
        const response = await runAction<{
          job: Job;
          logs: JobLog[];
          trace?: JournalEntry[];
        }>("jobs.get", { job_id: props.jobId });
        setJob(response.job);
        setLogs(response.logs);
        setTrace(response.trace ?? []);
        if (response.job.status !== "pending") break;
      }
      props.onReplayed();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setReplaying(false);
    }
  }

  onMount(() => void load());

  return (
    <section class="job-lifecycle">
      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>
      <Show when={loading()}>
        <Loading label={t("jobs.loading")} rows={3} />
      </Show>

      <Show when={!loading() && job()}>
        {(current) => (
          <>
            <Show when={current().error}>
              {(message) => (
                <div class="flow-failure" role="alert">
                  <span class="flow-failure-icon"><Icon name="alert" size={17} /></span>
                  <div>
                    <strong>{t("jobs.failed")}</strong>
                    <p>{message()}</p>
                  </div>
                </div>
              )}
            </Show>

            <Show
              when={lifecycleNodes().length > 0}
              fallback={<p class="muted">{t("jobs.noLogs")}</p>}
            >
              <FlowGraph
                nodes={lifecycleNodes()}
                edges={lifecycleEdges()}
                emptyLabel={t("jobs.noLogs")}
                highlight={
                  props.highlightLogId ? `log-${props.highlightLogId}` : undefined
                }
                actions={
                  <Show when={canReplay()}>
                    <button
                      class="secondary compact"
                      disabled={replaying()}
                      onClick={() => void replay()}
                    >
                      <Show
                        when={replaying()}
                        fallback={
                          <>
                            <Icon name="refresh" size={15} /> {t("jobs.replay")}
                          </>
                        }
                      >
                        <span class="spinner" /> {t("jobs.replaying")}
                      </Show>
                    </button>
                  </Show>
                }
              />
            </Show>
          </>
        )}
      </Show>
    </section>
  );
}

function payloadMetrics(payload: unknown): FlowMetric[] | undefined {
  const data = asRecord(payload);
  const metrics: FlowMetric[] = [];
  if (typeof data.subscription_id === "number") {
    metrics.push({ label: t("subscription.title"), value: `#${data.subscription_id}` });
  }
  if (Array.isArray(data.node_ids)) {
    metrics.push({ label: t("subscription.assignedNodes"), value: String(data.node_ids.length) });
  }
  if (typeof data.node_id === "string") {
    metrics.push({ label: t("nodes.colNode"), value: shortId(data.node_id) });
  }
  return metrics.length > 0 ? metrics : undefined;
}

function resultMetrics(result: unknown): FlowMetric[] | undefined {
  const data = asRecord(result);
  const metrics: FlowMetric[] = [];
  if (Array.isArray(data.added)) {
    metrics.push({ label: t("routing.added"), value: String(data.added.length), tone: "ok" });
  }
  if (Array.isArray(data.removed)) {
    metrics.push({ label: t("routing.removed"), value: String(data.removed.length) });
  }
  if (typeof data.notified === "boolean") {
    metrics.push({
      label: t("routing.notified"),
      value: data.notified ? t("json.yes") : t("json.no"),
      tone: data.notified ? "ok" : "warn",
    });
  }
  return metrics.length > 0 ? metrics : undefined;
}

function shortId(value: string): string {
  return value.length > 12 ? `${value.slice(0, 8)}…${value.slice(-3)}` : value;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function logFlowKey(message: string): string | null {
  switch (message) {
    case "Job queued":
      return "job.log.queued";
    case "Job started":
      return "job.log.started";
    case "Job applied":
      return "job.log.applied";
    case "Job failed":
      return "job.log.failed";
    case "Job replayed":
      return "job.log.replayed";
    default:
      return null;
  }
}

function logFlowStatus(message: string, level: string): FlowStatus {
  switch (message) {
    case "Job queued":
      return "pending";
    case "Job started":
      return "running";
    case "Job applied":
      return "success";
    case "Job failed":
      return "failed";
    case "Job replayed":
      return "warning";
    default:
      return level === "error" ? "failed" : level === "warn" ? "warning" : "idle";
  }
}
