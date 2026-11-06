import { Show } from "solid-js";
import type { Confirm } from "../types";
import type { RealtimeMode } from "../realtime";
import { Icon } from "./Icon";

export function Loading(props: { label?: string; rows?: number }) {
  return (
    <div class="loading-block" aria-live="polite">
      <div class="skeleton skeleton-title" />
      <ForRows count={props.rows ?? 4} />
      <span class="sr-only">{props.label ?? "Loading"}</span>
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
        <strong>Could not load this view</strong>
        <p>{props.message}</p>
      </div>
      <Show when={props.retry}>
        <button class="secondary" onClick={() => props.retry?.()}>
          <Icon name="refresh" size={16} /> Retry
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
        <button class="primary" onClick={() => props.action?.()}>{props.actionLabel ?? "Continue"}</button>
      </Show>
    </div>
  );
}

export function ConnectionBadge(props: { mode: RealtimeMode }) {
  const label = () => {
    switch (props.mode) {
      case "live": return "Live";
      case "polling": return "Polling";
      case "connecting": return "Connecting";
      default: return "Offline";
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
  return <span class={`pill danger-${props.level}`}>{props.level}</span>;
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
          <button class="secondary" onClick={props.onCancel}>Cancel</button>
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
  return (value / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

export function dateTime(value: number): string {
  if (!value) return "—";
  return new Date(value * 1000).toLocaleString();
}

export function relative(value: number): string {
  if (!value) return "—";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - value);
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}
