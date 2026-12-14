import { Show, createSignal, onCleanup, onMount } from "solid-js";
import { runAction } from "../api";
import type { JournalEntry, Manifest } from "../types";
import { Icon } from "./Icon";
import { JobLifecycle } from "./JobLifecycle";
import { LogFlow } from "./LogFlow";
import { num, t } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export function LogModal(props: {
  entry: JournalEntry;
  manifest: Manifest;
  onClose: () => void;
  onReplayed: () => void;
}) {
  const id = newModalId("log");
  const [trace, setTrace] = createSignal<JournalEntry[]>([]);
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
    if (props.entry.request_id) {
      void runAction<{ entries: JournalEntry[] }>("journal.list", {
        request_id: props.entry.request_id,
        limit: 50,
      })
        .then((response) =>
          setTrace(
            response.entries
              .filter(
                (entry) =>
                  (entry.source === "system" || entry.source === "node") &&
                  entry.log_id !== props.entry.log_id,
              )
              .sort((left, right) => left.log_id - right.log_id),
          ),
        )
        .catch(() => setTrace([]));
    }
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
  });

  return (
    <div
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal detail-modal log-modal" role="dialog" aria-modal="true" aria-labelledby="log-modal-title">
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
          <div class="log-audit-bar">
            <Show when={props.entry.request_id}>
              <span class="log-audit-item">
                <b>{t("logs.requestId")}</b>
                <code>{props.entry.request_id}</code>
              </span>
            </Show>
            <Show when={props.entry.actor}>
              <span class="log-audit-item">
                <b>{t("logs.actor")}</b>
                <span>{props.entry.actor}</span>
              </span>
            </Show>
            <Show when={props.entry.actor_ip}>
              <span class="log-audit-item">
                <b>{t("logs.actorIp")}</b>
                <code>{props.entry.actor_ip}</code>
              </span>
            </Show>
            <Show when={props.entry.client_type}>
              <span class="log-audit-item">
                <b>{t("logs.client")}</b>
                <span>
                  {props.entry.client_type}
                  {props.entry.client_version ? ` · ${props.entry.client_version}` : ""}
                </span>
              </span>
            </Show>
            <Show when={props.entry.user_agent}>
              <span class="log-audit-item log-audit-ua">
                <b>{t("logs.userAgent")}</b>
                <code title={props.entry.user_agent!}>{props.entry.user_agent}</code>
              </span>
            </Show>
            <Show when={props.entry.status}>
              <span class="log-audit-item">
                <b>{t("logs.colStatus")}</b>
                <span class={`log-status ${props.entry.status}`}>{props.entry.status}</span>
              </span>
            </Show>
            <Show when={props.entry.duration_ms !== null}>
              <span class="log-audit-item">
                <b>{t("logs.duration")}</b>
                <span>{num(props.entry.duration_ms!)} ms</span>
              </span>
            </Show>
            <Show when={props.entry.entry_hash}>
              <span class="log-audit-item log-audit-hash">
                <b>{t("logs.hash")}</b>
                <code title={props.entry.entry_hash!}>
                  {props.entry.entry_hash!.slice(0, 16)}…
                </code>
              </span>
            </Show>
          </div>
          <Show
            when={jobId()}
            fallback={
              <LogFlow
                entry={props.entry}
                manifest={props.manifest}
                trace={trace()}
              />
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
