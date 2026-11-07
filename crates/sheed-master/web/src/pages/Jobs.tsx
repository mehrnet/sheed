import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Job, JobCounts, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { JobModal } from "../components/JobModal";
import { ErrorPanel, Loading } from "../components/ui";
import { dateTime, num, t, tOr } from "../i18n";

export function Jobs(props: { manifest: Manifest; refresh: number }) {
  const [jobs, setJobs] = createSignal<Job[]>([]);
  const [counts, setCounts] = createSignal<JobCounts>({ pending: 0, applied: 0, failed: 0 });
  const [status, setStatus] = createSignal("all");
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedJob, setSelectedJob] = createSignal<number | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const response = await runAction<{
        jobs: Job[];
        counts: JobCounts;
        next_cursor: number | null;
      }>("jobs.list", { status: status(), limit: 100 });
      setJobs(response.jobs);
      setCounts(response.counts);
    } catch (cause) {
      setError(errorMessage(cause));
      setJobs([]);
    } finally {
      setLoading(false);
    }
  }

  onMount(() => void load());
  createEffect(
    on(
      () => props.refresh,
      () => void load(),
      { defer: true },
    ),
  );
  createEffect(
    on(
      () => status(),
      () => void load(),
      { defer: true },
    ),
  );

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="activity" size={14} /> {t("jobs.eyebrow")}</div>
          <h1>{t("nav.jobs")}</h1>
          <p class="muted">{t("jobs.subtitle")}</p>
        </div>
        <div class="page-actions">
          <label class="page-size">
            <Icon name="filter" size={14} />
            {t("jobs.filter")}
            <select value={status()} onChange={(event) => setStatus(event.currentTarget.value)}>
              <option value="all">{t("jobs.all")}</option>
              <option value="pending">{t("jobs.pending")}</option>
              <option value="applied">{t("jobs.applied")}</option>
              <option value="failed">{t("jobs.failed")}</option>
            </select>
          </label>
          <button
            class="icon-button"
            onClick={() => void load()}
            title={t("common.refresh")}
            aria-label={t("common.refresh")}
          >
            <Icon name="refresh" size={17} />
          </button>
        </div>
      </section>

      <section class="job-count-grid">
        <CountCard icon="clock" label={t("jobs.pending")} value={counts().pending} tone="pending" />
        <CountCard icon="check" label={t("jobs.applied")} value={counts().applied} tone="applied" />
        <CountCard icon="alert" label={t("jobs.failed")} value={counts().failed} tone="failed" />
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("jobs.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={jobs().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="activity" size={28} /></div>
              <h3>{t("jobs.emptyTitle")}</h3>
              <p>{t("jobs.emptyBody")}</p>
            </div>
          }
        >
          <section class="table-card">
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("jobs.colJob")}</th>
                    <th>{t("jobs.colKind")}</th>
                    <th>{t("jobs.colStatus")}</th>
                    <th>{t("jobs.colAttempts")}</th>
                    <th>{t("jobs.colCreated")}</th>
                    <th>{t("jobs.colFinished")}</th>
                    <th>{t("jobs.colError")}</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={jobs()}>
                    {(job) => (
                      <tr class="job-row" onClick={() => setSelectedJob(job.job_id)}>
                        <td><span class="mono strong">#{job.job_id}</span></td>
                        <td>
                          <span class="job-kind">
                            {tOr(`job.kind.${job.kind}`, job.kind)}
                          </span>
                        </td>
                        <td>
                          <span class={`pill job-status ${job.status}`}>
                            {t(`jobs.${job.status}`)}
                          </span>
                        </td>
                        <td>{num(job.attempts)}</td>
                        <td>{dateTime(job.created_at)}</td>
                        <td>{job.finished_at ? dateTime(job.finished_at) : "—"}</td>
                        <td>
                          <span class="job-error-cell" title={job.error ?? ""}>
                            {job.error ?? "—"}
                          </span>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </section>
        </Show>
      </Show>

      <Show when={selectedJob()}>
        {(jobId) => (
          <JobModal
            jobId={jobId()}
            manifest={props.manifest}
            onClose={() => setSelectedJob(null)}
            onReplayed={() => void load()}
          />
        )}
      </Show>
    </div>
  );
}

function CountCard(props: {
  icon: string;
  label: string;
  value: number;
  tone: "pending" | "applied" | "failed";
}) {
  return (
    <div class={`job-count-card ${props.tone}`}>
      <span class="job-count-icon"><Icon name={props.icon} size={18} /></span>
      <div>
        <div class="stat-label">{props.label}</div>
        <div class="job-count-value">{num(props.value)}</div>
      </div>
    </div>
  );
}
