import { Show, onCleanup, onMount } from "solid-js";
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
            <p>{t("logs.jobSubtitle")}</p>
          </div>
          <div class="modal-bar-actions">
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <Show
            when={jobId()}
            fallback={
              <>
                <div class="log-meta">
                  <span class="log-source">
                    {tOr(`logs.source.${props.entry.source}`, props.entry.source)}
                  </span>
                  <span class="mono log-meta-id" title={props.entry.source_id ?? ""}>
                    {props.entry.source_id ?? "—"}
                  </span>
                  <span class={`job-log-level ${props.entry.level}`}>
                    {tOr(`logs.level.${props.entry.level}`, props.entry.level)}
                  </span>
                  <Show when={props.entry.actor}>
                    <span class="log-meta-actor">
                      <Icon name="user" size={12} /> {props.entry.actor}
                    </span>
                  </Show>
                  <span class="log-meta-time">{dateTime(props.entry.created_at)}</span>
                </div>

                <div class={`log-message ${props.entry.level}`}>{props.entry.message}</div>

                <Show when={props.entry.context}>
                  {(context) => <JsonView value={context()} label={t("logs.context")} />}
                </Show>
              </>
            }
          >
            {(value) => (
              <JobLifecycle
                jobId={value()}
                entry={props.entry}
                manifest={props.manifest}
                highlightLogId={
                  props.entry.source === "job" ? props.entry.log_id : undefined
                }
                onReplayed={props.onReplayed}
              />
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
