import { Show, onCleanup, onMount, type JSX } from "solid-js";
import type { JournalEntry, Manifest } from "../types";
import { Icon } from "./Icon";
import { JobLifecycle } from "./JobLifecycle";
import { JsonView } from "./JsonView";
import { dateTime, num, t, tOr } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export function LogModal(props: {
  entry: JournalEntry;
  manifest: Manifest;
  onClose: () => void;
  onReplayed: () => void;
}) {
  const id = newModalId("log");
  const jobId = () => {
    if (props.entry.source === "job") {
      const value = Number(props.entry.source_id);
      return Number.isInteger(value) && value > 0 ? value : null;
    }
    if (props.entry.source === "action") {
      const context = asRecord(props.entry.context);
      const result = asRecord(context.result);
      const job = asRecord(result.job);
      const value = job.job_id ?? result.job_id ?? context.job_id;
      return typeof value === "number" && value > 0 ? value : null;
    }
    return null;
  };

  onMount(() => {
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
      <div class="modal detail-modal" role="dialog" aria-modal="true" aria-labelledby="log-modal-title">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="receipt" size={22} /></span>
          <div class="modal-bar-copy">
            <h2 id="log-modal-title">{t("logs.jobTitle", { id: num(props.entry.log_id) })}</h2>
            <p>
              {tOr(`logs.source.${props.entry.source}`, props.entry.source)} ·{" "}
              {tOr(`logs.level.${props.entry.level}`, props.entry.level)}
            </p>
          </div>
          <div class="modal-bar-actions">
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <div class="job-summary-grid">
            <Summary
              label={t("logs.source")}
              value={tOr(`logs.source.${props.entry.source}`, props.entry.source)}
            />
            <Summary label={t("logs.sourceId")} value={props.entry.source_id ?? "—"} />
            <Summary
              label={t("logs.level")}
              value={
                <span class={`job-log-level ${props.entry.level}`}>
                  {tOr(`logs.level.${props.entry.level}`, props.entry.level)}
                </span>
              }
            />
            <Summary label={t("logs.actor")} value={props.entry.actor ?? "—"} />
            <Summary label={t("logs.created")} value={dateTime(props.entry.created_at)} />
          </div>

          <div class={`log-message ${props.entry.level}`}>{props.entry.message}</div>

          <Show when={jobId()}>
            {(value) => (
              <JobLifecycle
                jobId={value()}
                manifest={props.manifest}
                onReplayed={props.onReplayed}
              />
            )}
          </Show>

          <Show when={props.entry.context}>
            {(context) => (
              <details class="advanced" open={!jobId()}>
                <summary>{t("logs.context")}</summary>
                <JsonView value={context()} label={t("logs.context")} />
              </details>
            )}
          </Show>
        </div>
      </div>
    </div>
  );
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function Summary(props: { label: string; value: JSX.Element | string }) {
  return (
    <div class="job-summary">
      <span class="stat-label">{props.label}</span>
      <div class="job-summary-value">{props.value}</div>
    </div>
  );
}
