import { Show, createMemo, createSignal, onMount } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Job, JobLog, Manifest } from "../types";
import { Icon } from "./Icon";
import { ErrorPanel, Loading } from "./ui";
import { JsonView } from "./JsonView";
import { FlowGraph, duration, type FlowEdge, type FlowNode, type FlowStatus } from "./FlowGraph";
import { num, t, tOr } from "../i18n";
import { showToast } from "../toast";

export function JobLifecycle(props: {
  jobId: number;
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
    return entries.map((entry, index) => {
      const previous = index > 0 ? entries[index - 1] : null;
      const key = logFlowKey(entry.message);
      return {
        id: `log-${entry.log_id}`,
        title: key ? tOr(key, entry.message) : entry.message,
        subtitle: tOr(`jobs.level.${entry.level}`, entry.level),
        status: logFlowStatus(entry.message, entry.level),
        at: entry.created_at,
        duration_secs: previous
          ? Math.max(0, entry.created_at - previous.created_at)
          : null,
        details: entry.context ?? undefined,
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
  const jobData = createMemo(() => {
    const current = job();
    if (!current) return {};
    const payload = asRecord(current.payload);
    const result = asRecord(current.result);
    const outcome: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(result)) {
      if (key in payload && JSON.stringify(payload[key]) === JSON.stringify(value)) continue;
      outcome[key] = value;
    }
    const data: Record<string, unknown> = { input: payload };
    if (Object.keys(outcome).length > 0) data.outcome = outcome;
    return data;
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
      <div class="job-lifecycle-head">
        <div>
          <h3>{t("jobs.lifecycle")}</h3>
          <p class="muted">{t("jobs.lifecycleSubtitle")}</p>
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

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>
      <Show when={loading()}>
        <Loading label={t("jobs.loading")} rows={3} />
      </Show>

      <Show when={!loading() && job()}>
        {(current) => (
          <>
            <div class="job-lifecycle-meta">
              <span class="job-kind">
                {tOr(`job.kind.${current().kind}`, current().kind)}
              </span>
              <span class={`pill job-status ${current().status}`}>
                {t(`jobs.${current().status}`)}
              </span>
              <span>{t("jobs.attempts")}: {num(current().attempts)}</span>
              <span>{t("jobs.replays")}: {num(current().replay_count)}</span>
              <Show when={current().requested_by}>
                {(actor) => <span>{t("jobs.requestedBy")}: {actor()}</span>}
              </Show>
              <Show when={totalSeconds() !== null}>
                <span>{t("flow.duration")}: {duration(totalSeconds()!)}</span>
              </Show>
            </div>

            <Show when={current().error}>
              {(message) => <div class="inline-error job-error">{message()}</div>}
            </Show>

            <section class="job-log-section">
              <div class="job-log-head">
                <h3>{t("jobs.transitions")}</h3>
                <span class="muted">{num(logs().length)}</span>
              </div>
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
            </section>

            <JsonView value={jobData()} label={t("jobs.data")} />
          </>
        )}
      </Show>
    </section>
  );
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
