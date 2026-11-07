import { For, onCleanup, onMount, Show } from "solid-js";
import type { ActionSpec } from "../types";
import { Icon, actionIcon } from "./Icon";
import { DangerPill } from "./ui";
import { ActionForm } from "./ActionForm";
import { t, tOr } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";

export function ActionModal(props: {
  action: ActionSpec;
  initial?: Record<string, unknown>;
  hideFields?: string[];
  undo?: { label?: string; run: () => Promise<void> | void };
  onClose: () => void;
  onExecuted: () => void;
}) {
  const id = newModalId("action");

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
      <div class="modal action-modal" role="dialog" aria-modal="true" aria-labelledby="action-modal-title">
        <header class="action-modal-head">
          <span class="action-modal-icon"><Icon name={actionIcon(props.action.id)} size={22} /></span>
          <div class="action-modal-copy">
            <div class="eyebrow">{t("action.eyebrow")}</div>
            <h2 id="action-modal-title">{tOr(`actions.${props.action.id}.title`, props.action.title)}</h2>
            <p>{tOr(`actions.${props.action.id}.description`, props.action.description)}</p>
          </div>
          <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
            <Icon name="x" size={18} />
          </button>
        </header>

        <div class="chips">
          <span class="chip mono">{props.action.id}</span>
          <span class="chip">{props.action.safe ? t("action.readOnly") : t("action.mutation")}</span>
          <For each={props.action.permissions}>
            {(permission) => <span class="chip">{permission}</span>}
          </For>
          <DangerPill level={props.action.danger} />
        </div>

        <ActionForm
          action={props.action}
          initial={props.initial}
          hideFields={props.hideFields}
          undo={props.undo}
          onExecuted={props.onExecuted}
          onClose={props.onClose}
        />
      </div>
    </div>
  );
}
