import { For, Show, createSignal, onCleanup, onMount, type JSX } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Job, JobLog, Manifest } from "../types";
import { Icon } from "./Icon";
import { ErrorPanel, Loading } from "./ui";
import { dateTime, num, t, tOr } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";
import { showToast } from "../toast";

export function JobModal(props: {
  jobId: number;
  manifest: Manifest;
  onClose: () => void;
  onReplayed: () => void;
}) {
  const [job, setJob] = createSignal<Job | null>(null);
  const [logs, setLogs] = createSignal<JobLog[]>([]);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [replaying, setReplaying] = createSignal(false);
  const id = newModalId("job");
  const replayAction = () => props.manifest.actions.find((action) => action.id === "jobs.replay");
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

  onMount(() => {
    void load();
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id)) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
  });

  return (
    <div
      class="modal-backdrop action-backdrop"
      style={{ "z-index": String(60 + modalDepth(id)) }}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal detail-modal" role="dialog" aria-modal="true" aria-labelledby="job-modal-title">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="activity" size={22} /></span>
          <div class="modal-bar-copy">
            <div class="eyebrow">{t("jobs.eyebrow")}</div>
            <h2 id="job-modal-title">{t("jobs.jobTitle", { id: num(props.jobId) })}</h2>
            <p>{t("jobs.jobSubtitle")}</p>
          </div>
          <div class="modal-bar-actions">
            <Show when={canReplay()}>
              <button class="primary" disabled={replaying()} onClick={() => void replay()}>
                <Show
                  when={replaying()}
                  fallback={
                    <>
                      <Icon name="refresh" size={16} /> {t("jobs.replay")}
                    </>
                  }
                >
                  <span class="spinner" /> {t("jobs.replaying")}
                </Show>
              </button>
            </Show>
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <Show when={error()}>
            <ErrorPanel message={error()!} retry={() => void load()} />
          </Show>
          <Show when={loading()}>
            <Loading label={t("jobs.loading")} rows={4} />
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

                <details class="advanced" open>
                  <summary>{t("jobs.payload")}</summary>
                  <pre class="json-block">{JSON.stringify(current().payload, null, 2)}</pre>
                </details>
                <Show when={current().result !== null}>
                  <details class="advanced">
                    <summary>{t("jobs.result")}</summary>
                    <pre class="json-block">{JSON.stringify(current().result, null, 2)}</pre>
                  </details>
                </Show>

                <section class="job-log-section">
                  <div class="job-log-head">
                    <h3>{t("jobs.logs")}</h3>
                    <span class="muted">{num(logs().length)}</span>
                  </div>
                  <Show when={logs().length > 0} fallback={<p class="muted">{t("jobs.noLogs")}</p>}>
                    <div class="job-log-list">
                      <For each={logs()}>
                        {(entry) => (
                          <div class={`job-log ${entry.level}`}>
                            <span class={`job-log-level ${entry.level}`}>
                              {tOr(`jobs.level.${entry.level}`, entry.level)}
                            </span>
                            <div class="job-log-copy">
                              <strong>{entry.message}</strong>
                              <span class="muted">{dateTime(entry.created_at)}</span>
                              <Show when={entry.context}>
                                <details class="job-log-context">
                                  <summary>{t("common.details")}</summary>
                                  <pre class="json-block">{JSON.stringify(entry.context, null, 2)}</pre>
                                </details>
                              </Show>
                            </div>
                          </div>
                        )}
                      </For>
                    </div>
                  </Show>
                </section>
              </>
            )}
          </Show>
        </div>
      </div>
    </div>
  );
}

function Summary(props: { label: string; value: JSX.Element | string }) {
  return (
    <div class="job-summary">
      <span class="stat-label">{props.label}</span>
      <div class="job-summary-value">{props.value}</div>
    </div>
  );
}
