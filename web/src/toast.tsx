import { Show, createSignal } from "solid-js";
import { Icon } from "./components/Icon";
import { t } from "./i18n";

interface ToastState {
  id: number;
  message: string;
  tone: "ok" | "danger";
  actionLabel?: string;
  onAction?: () => void | Promise<void>;
}

const [toast, setToast] = createSignal<ToastState | null>(null);
let timer: number | undefined;
let nextId = 1;

export { toast };

export function showToast(
  message: string,
  options: {
    actionLabel?: string;
    onAction?: () => void | Promise<void>;
    tone?: "ok" | "danger";
    duration?: number;
  } = {},
) {
  if (timer) window.clearTimeout(timer);
  const id = nextId++;
  setToast({
    id,
    message,
    tone: options.tone ?? "ok",
    actionLabel: options.actionLabel,
    onAction: options.onAction,
  });
  timer = window.setTimeout(() => {
    setToast((current) => (current?.id === id ? null : current));
  }, options.duration ?? 5_000);
}

export function dismissToast() {
  if (timer) window.clearTimeout(timer);
  setToast(null);
}

export function ToastHost() {
  return (
    <Show when={toast()}>
      {(current) => (
        <div class={`toast toast-action ${current().tone}`} role="status">
          <Icon name={current().tone === "danger" ? "alert" : "check"} size={15} />
          <span class="toast-message">{current().message}</span>
          <Show when={current().actionLabel}>
            <button
              class="toast-undo"
              onClick={async () => {
                const action = current().onAction;
                dismissToast();
                try {
                  await action?.();
                } catch {
                  showToast(t("result.undoFailed"), { tone: "danger", duration: 4_000 });
                }
              }}
            >
              {current().actionLabel}
            </button>
          </Show>
          <button class="toast-close" onClick={dismissToast} aria-label={t("common.dismiss")}>
            <Icon name="x" size={13} />
          </button>
        </div>
      )}
    </Show>
  );
}
