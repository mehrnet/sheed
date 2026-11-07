import { Show, onCleanup, onMount } from "solid-js";
import type { Confirm } from "../types";
import type { RealtimeMode } from "../realtime";
import { Icon } from "./Icon";
import { num, t } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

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
  const id = newModalId("confirm");
  const danger = () => props.confirm.danger === "danger";

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id)) props.onCancel();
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
        if (event.target === event.currentTarget) props.onCancel();
      }}
    >
      <div
        class={`modal confirm-modal ${danger() ? "danger" : "warning"}`}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="confirm-modal-title"
      >
        <header class="modal-bar">
          <span class={`modal-bar-icon ${danger() ? "danger" : "warning"}`}>
            <Icon name={danger() ? "alert" : "shield"} size={22} />
          </span>
          <div class="modal-bar-copy">
            <div class="eyebrow">{t("confirm.eyebrow")}</div>
            <h2 id="confirm-modal-title">{props.confirm.title}</h2>
            <p>{props.confirm.body}</p>
          </div>
          <div class="modal-bar-actions">
            <button type="button" class="secondary" onClick={props.onCancel}>
              {t("common.cancel")}
            </button>
            <button
              type="button"
              class={danger() ? "danger" : "primary"}
              onClick={props.onConfirm}
            >
              {props.confirm.confirm_label || t("common.confirm")}
            </button>
            <button
              type="button"
              class="icon-button"
              onClick={props.onCancel}
              aria-label={t("common.close")}
            >
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>
        <div class="modal-body">
          <div class={`confirm-callout ${danger() ? "danger" : "warning"}`}>
            <span class="confirm-callout-icon">
              <Icon name={danger() ? "flame" : "shield"} size={20} />
            </span>
            <div>
              <strong>{danger() ? t("confirm.dangerTitle") : t("confirm.reviewTitle")}</strong>
              <p>{danger() ? t("confirm.dangerBody") : t("confirm.reviewBody")}</p>
            </div>
          </div>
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
