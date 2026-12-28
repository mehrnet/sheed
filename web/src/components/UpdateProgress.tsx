import { Show } from "solid-js";
import type { UpdateJob } from "../types";
import { Icon } from "./Icon";
import { num, t, tOr } from "../i18n";

export function UpdateProgress(props: { job: UpdateJob; compact?: boolean }) {
  const job = () => props.job;
  const tone = () => {
    if (job().status === "failed") return "bad";
    if (job().status === "completed") return "ok";
    return "active";
  };
  return (
    <div class={`update-progress ${tone()}${props.compact ? " compact" : ""}`}>
      <div class="update-progress-head">
        <strong>
          {props.compact ? "" : `${t("updates.job")} #${job().id} · `}
          {tOr(`updates.status.${job().status}`, job().status)}
        </strong>
        <span class="mono">v{job().target_version} · {job().progress}%</span>
      </div>
      <div class="update-bar" role="progressbar" aria-valuenow={job().progress} aria-valuemin={0} aria-valuemax={100}>
        <span style={{ width: `${Math.max(0, Math.min(100, job().progress))}%` }} />
      </div>
      <div class="update-progress-detail muted small">
        <Show when={job().message} fallback={<span>{tOr(`updates.status.${job().status}`, job().status)}</span>}>
          {(message) => <span>{message()}</span>}
        </Show>
        <Show when={job().bytes_total}>
          {(total) => (
            <span class="mono">{num(job().bytes_downloaded)} / {num(total())} bytes</span>
          )}
        </Show>
      </div>
      <Show when={job().error}>
        <p class="update-error"><Icon name="alert" size={14} /> {job().error}</p>
      </Show>
    </div>
  );
}
