import { Show, createSignal, onCleanup, onMount } from "solid-js";
import type { ActionSpec } from "../types";
import { Icon, actionIcon } from "./Icon";
import { ActionForm } from "./ActionForm";
import { InfoHint } from "./InfoHint";
import { packageActionsHintDetails } from "../hints";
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
  const formId = `${id}-form`;
  const [formState, setFormState] = createSignal({
    loading: false,
    pending: false,
    previewing: false,
    hasResult: false,
  });
  const runLabel = () =>
    props.action.confirm
      ? tOr(
          `actions.${props.action.id}.confirmLabel`,
          props.action.confirm.confirm_label || t("action.run"),
        )
      : tOr(`actions.${props.action.id}.title`, props.action.title);
  const quotaAction = () =>
    [
      "subscriptions.burn_quota",
      "subscriptions.void_quota",
      "subscriptions.activate_quota",
      "subscriptions.activate_roaming",
    ].includes(props.action.id);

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
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal action-modal" role="dialog" aria-modal="true" aria-labelledby="action-modal-title">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name={actionIcon(props.action.id)} size={22} /></span>
          <div class="modal-bar-copy">
            <h2 id="action-modal-title" class="title-with-info">
              {tOr(`actions.${props.action.id}.title`, props.action.title)}
              <Show when={quotaAction()}>
                <InfoHint
                  title={t("packageActions.doc.title")}
                  info={tOr(`actions.${props.action.id}.description`, props.action.description)}
                  details={packageActionsHintDetails()}
                  class="table-info-button"
                />
              </Show>
            </h2>
            <p>{tOr(`actions.${props.action.id}.description`, props.action.description)}</p>
          </div>
          <div class="modal-bar-actions">
            <Show when={!formState().hasResult}>
              <Show when={props.action.previewable}>
                <button
                  type="submit"
                  form={formId}
                  name="intent"
                  value="preview"
                  class="secondary"
                  disabled={
                    formState().loading ||
                    formState().pending ||
                    formState().previewing
                  }
                >
                  <Show
                    when={formState().previewing}
                    fallback={
                      <>
                        <Icon name="eye" size={16} /> {t("preview.button")}
                      </>
                    }
                  >
                    <span class="spinner" /> {t("preview.running")}
                  </Show>
                </button>
              </Show>
              <button
                type="submit"
                form={formId}
                name="intent"
                value="run"
                class={props.action.danger === "danger" ? "danger" : "primary"}
                disabled={
                  formState().loading ||
                  formState().pending ||
                  formState().previewing
                }
              >
                <Show
                  when={formState().loading}
                  fallback={
                    <>
                      {runLabel()}
                      <Icon name="arrow-right" class="directional" size={16} />
                    </>
                  }
                >
                  <span class="spinner" /> {t("action.running")}
                </Show>
              </button>
            </Show>
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <div class="modal-body">
          <ActionForm
            action={props.action}
            initial={props.initial}
            hideFields={props.hideFields}
            undo={props.undo}
            formId={formId}
            onStateChange={setFormState}
            onExecuted={props.onExecuted}
            onClose={props.onClose}
          />
        </div>
      </div>
    </div>
  );
}
