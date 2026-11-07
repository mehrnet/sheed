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
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [replaying, setReplaying] = createSignal(false);
  const replayAction = () => props.manifest.actions.find((action) => action.id === "jobs.replay");
  const lifecycleNodes = createMemo<FlowNode[]>(() => {
    const entries = logs();
    const currentJob = job();
    return entries.map((entry, index) => {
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
      return {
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
        column: index,
        row: 0,
      };
    });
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
  const totalSeconds = () => {
    const current = job();
    if (!current) return null;
    if (current.finished_at !== null) {
      return Math.max(0, current.finished_at - current.created_at);
    }
    const nodes = lifecycleNodes();
    if (nodes.length > 1 && nodes[0].at && nodes[nodes.length - 1].at) {
      return Math.max(0, nodes[nodes.length - 1].at! - nodes[0].at!);
    }
    return null;
  };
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
      const response = await runAction<{ job: Job; logs: JobLog[] }>("jobs.get", {
        job_id: props.jobId,
      });
      setJob(response.job);
      setLogs(response.logs);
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
        const response = await runAction<{ job: Job; logs: JobLog[] }>("jobs.get", {
          job_id: props.jobId,
        });
        setJob(response.job);
        setLogs(response.logs);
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
            <div class="flow-summary">
              <div class="flow-summary-main">
                <div class="flow-summary-meta">
                  <span class="log-source">
                    {tOr(`logs.source.${props.entry.source}`, props.entry.source)}
                  </span>
                  <span class="mono flow-summary-id" title={props.entry.source_id ?? ""}>
                    {props.entry.source_id ?? "—"}
                  </span>
                  <span class={`job-log-level ${props.entry.level}`}>
                    {tOr(`logs.level.${props.entry.level}`, props.entry.level)}
                  </span>
                  <Show when={props.entry.actor}>
                    <span class="flow-summary-actor">
                      <Icon name="user" size={12} /> {props.entry.actor}
                    </span>
                  </Show>
                  <span class="flow-summary-time">
                    {dateTime(props.entry.created_at)}
                  </span>
                </div>
                <div class="flow-summary-job">
                  <span class="job-kind">
                    {tOr(`job.kind.${current().kind}`, current().kind)}
                  </span>
                  <span class={`pill job-status ${current().status}`}>
                    {t(`jobs.${current().status}`)}
                  </span>
                  <span>{t("jobs.attempts")}: {num(current().attempts)}</span>
                  <span>{t("jobs.replays")}: {num(current().replay_count)}</span>
                  <Show
                    when={
                      current().requested_by &&
                      current().requested_by !== props.entry.actor
                    }
                  >
                    {(actor) => <span>{t("jobs.requestedBy")}: {actor()}</span>}
                  </Show>
                  <Show when={totalSeconds() !== null}>
                    <span>{t("flow.duration")}: {duration(totalSeconds()!)}</span>
                  </Show>
                </div>
              </div>
              <Show when={canReplay()}>
                <button class="secondary compact" disabled={replaying()} onClick={() => void replay()}>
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
            </div>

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
