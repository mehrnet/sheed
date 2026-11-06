import { Show } from "solid-js";
import type { Confirm } from "../types";
import type { RealtimeMode } from "../realtime";
import { Icon } from "./Icon";
import { num, t } from "../i18n";

export function Loading(props: { label?: string; rows?: number }) {
  return (
    <div class="loading-block" aria-live="polite">
      <div class="skeleton skeleton-title" />
      <ForRows count={props.rows ?? 4} />
      <span class="sr-only">{props.label ?? t("common.loading")}</span>
    </div>
  );
}

function ForRows(props: { count: number }) {
  return (
    <>
      {Array.from({ length: props.count }, (_, index) => (
        <div class="skeleton skeleton-row" style={{ "animation-delay": `${index * 60}ms` }} />
      ))}
    </>
  );
}

export function ErrorPanel(props: { message: string; retry?: () => void }) {
  return (
    <div class="error-panel" role="alert">
      <div class="error-icon">
        <Icon name="alert" size={22} />
      </div>
      <div class="error-copy">
        <strong>{t("error.loadView")}</strong>
        <p>{props.message}</p>
      </div>
      <Show when={props.retry}>
        <button class="secondary" onClick={() => props.retry?.()}>
          <Icon name="refresh" size={16} /> {t("common.retry")}
        </button>
      </Show>
    </div>
  );
}

export function EmptyState(props: { icon?: string; title: string; body: string; action?: () => void; actionLabel?: string }) {
  return (
    <div class="empty-state">
      <div class="empty-icon"><Icon name={props.icon ?? "package"} size={28} /></div>
      <h3>{props.title}</h3>
      <p>{props.body}</p>
      <Show when={props.action}>
        <button class="primary" onClick={() => props.action?.()}>{props.actionLabel ?? t("empty.continue")}</button>
      </Show>
    </div>
  );
}

export function ConnectionBadge(props: { mode: RealtimeMode }) {
  const label = () => {
    switch (props.mode) {
      case "live": return t("connection.live");
      case "polling": return t("connection.polling");
      case "connecting": return t("connection.connecting");
      default: return t("connection.offline");
    }
  };
  const icon = () => (props.mode === "offline" ? "wifi-off" : "wifi");
  return (
    <span class={`connection-badge connection-${props.mode}`} title={`Realtime transport: ${props.mode}`}>
      <Icon name={icon()} size={14} />
      {label()}
    </span>
  );
}

export function DangerPill(props: { level: "normal" | "warning" | "danger" }) {
  return <span class={`pill danger-${props.level}`}>{t(`danger.${props.level}`)}</span>;
}

export function ConfirmDialog(props: {
  confirm: Confirm;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <div class="modal-backdrop" onClick={(event) => {
      if (event.target === event.currentTarget) props.onCancel();
    }}>
      <div class="modal" role="dialog" aria-modal="true">
        <div class={`modal-mark modal-${props.confirm.danger}`}>
          <Icon name={props.confirm.danger === "danger" ? "alert" : "shield"} size={24} />
        </div>
        <h2>{props.confirm.title}</h2>
        <p>{props.confirm.body}</p>
        <div class="modal-actions">
          <button class="secondary" onClick={props.onCancel}>{t("common.cancel")}</button>
          <button class={props.confirm.danger === "danger" ? "danger" : "primary"} onClick={props.onConfirm}>
            {props.confirm.confirm_label}
          </button>
        </div>
      </div>
    </div>
  );
}

export function bytes(value: number): string {
  if (value === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const exponent = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  const amount = value / 1024 ** exponent;
  return `${amount >= 100 ? amount.toFixed(0) : amount.toFixed(1)} ${units[exponent]}`;
}

export function centi(value: number): string {
  return num(value / 100, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

export function relative(value: number): string {
  if (!value) return "—";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - value);
  if (seconds < 60) return t("time.secondsAgo", { count: num(seconds) });
  if (seconds < 3600) return t("time.minutesAgo", { count: num(Math.floor(seconds / 60)) });
  if (seconds < 86400) return t("time.hoursAgo", { count: num(Math.floor(seconds / 3600)) });
  return t("time.daysAgo", { count: num(Math.floor(seconds / 86400)) });
}
