import { For, Show, onCleanup, onMount, type JSX } from "solid-js";
import { FlowNode, duration, flowStatusIcon } from "./FlowGraph";
import { Icon } from "./Icon";
import { JsonView } from "./JsonView";
import { dateTime, t } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export function FlowNodeModal(props: { node: FlowNode; onClose: () => void }) {
  const id = newModalId("flow-node");
  const iconTone = () => {
    if (props.node.status === "failed") return "danger";
    if (props.node.status === "warning" || props.node.status === "pending") return "warning";
    return "";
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
      <div class="modal detail-modal" role="dialog" aria-modal="true" aria-labelledby="flow-node-title">
        <header class="modal-bar">
          <span class={`modal-bar-icon ${iconTone()}`}>
            <Icon name={props.node.icon ?? flowStatusIcon(props.node.status)} size={22} />
          </span>
          <div class="modal-bar-copy">
            <h2 id="flow-node-title">{props.node.title}</h2>
            <p>{props.node.subtitle ?? t("flow.nodeDetails")}</p>
          </div>
          <div class="modal-bar-actions">
            <span class={`flow-status ${props.node.status}`}>
              {t(`flow.status.${props.node.status}`)}
            </span>
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <div class="job-summary-grid">
            <Show when={props.node.at}>
              <Summary label={t("flow.time")} value={dateTime(props.node.at!)} />
            </Show>
            <Show
              when={
                props.node.duration_secs !== null &&
                props.node.duration_secs !== undefined
              }
            >
              <Summary
                label={t("flow.duration")}
                value={duration(props.node.duration_secs!)}
              />
            </Show>
            <For each={props.node.metrics ?? []}>
              {(metric) => <Summary label={metric.label} value={metric.value} />}
            </For>
          </div>

          <Show
            when={props.node.details !== undefined && props.node.details !== null}
            fallback={<p class="muted">{t("flow.noDetails")}</p>}
          >
            <JsonView value={props.node.details} label={t("flow.details")} />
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
