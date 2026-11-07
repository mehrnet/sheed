import { Show, createMemo, createSignal, onMount, type JSX } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Job, JobLog, Manifest } from "../types";
import { Icon } from "./Icon";
import { ErrorPanel, Loading } from "./ui";
import { JsonView } from "./JsonView";
import { FlowGraph, duration, type FlowEdge, type FlowNode, type FlowStatus } from "./FlowGraph";
import { dateTime, num, t, tOr } from "../i18n";
import { showToast } from "../toast";

export function JobLifecycle(props: {
  jobId: number;
  manifest: Manifest;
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
  const selectedLogId = () => {
    const nodes = lifecycleNodes();
    return nodes.length > 0 ? nodes[nodes.length - 1].id : undefined;
  };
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
          <Show when={totalSeconds() !== null}>
            <span class="muted">
              {t("flow.duration")}: {duration(totalSeconds()!)}
            </span>
          </Show>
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
            <div class="job-summary-grid">
              <Summary
                label={t("jobs.kind")}
                value={
                  <span class="job-kind">
                    {tOr(`job.kind.${current().kind}`, current().kind)}
                  </span>
                }
              />
              <Summary
                label={t("jobs.status")}
                value={
                  <span class={`pill job-status ${current().status}`}>
                    {t(`jobs.${current().status}`)}
                  </span>
                }
              />
              <Summary label={t("jobs.attempts")} value={num(current().attempts)} />
              <Summary label={t("jobs.replays")} value={num(current().replay_count)} />
              <Summary label={t("jobs.created")} value={dateTime(current().created_at)} />
              <Summary
                label={t("jobs.finished")}
                value={current().finished_at ? dateTime(current().finished_at!) : "—"}
              />
              <Summary label={t("jobs.requestedBy")} value={current().requested_by ?? "—"} />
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
                  defaultSelected={selectedLogId()}
                  emptyLabel={t("jobs.noLogs")}
                />
              </Show>
            </section>

            <JsonView value={current().payload} label={t("jobs.payload")} />
            <Show when={current().result !== null}>
              <JsonView value={current().result} label={t("jobs.result")} />
            </Show>
          </>
        )}
      </Show>
    </section>
  );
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

function Summary(props: { label: string; value: JSX.Element | string }) {
  return (
    <div class="job-summary">
      <span class="stat-label">{props.label}</span>
      <div class="job-summary-value">{props.value}</div>
    </div>
  );
}
