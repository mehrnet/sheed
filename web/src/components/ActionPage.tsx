import { Show, type JSX } from "solid-js";
import type { ActionSpec } from "../types";
import { Icon } from "./Icon";
import { ActionModal } from "./ActionModal";
import { EmptyState, ErrorPanel, Loading } from "./ui";
import { t } from "../i18n";

export function ActionModalHost(props: {
  action: ActionSpec | null;
  initial?: Record<string, unknown>;
  hideFields?: string[];
  undo?: { label?: string; run: () => Promise<void> | void };
  onClose: () => void;
  onExecuted: (action: ActionSpec) => void;
}) {
  return (
    <Show when={props.action}>
      {(action) => (
        <ActionModal
          action={action()}
          initial={props.initial}
          hideFields={props.hideFields}
          undo={props.undo}
          onClose={props.onClose}
          onExecuted={() => props.onExecuted(action())}
        />
      )}
    </Show>
  );
}

export function ResourceTable(props: {
  loading: boolean;
  error: string | null;
  retry: () => void;
  loadingLabel: string;
  loadingRows?: number;
  empty: boolean;
  emptyIcon: string;
  emptyTitle: string;
  emptyBody: string;
  tableClass?: string;
  children: JSX.Element;
}) {
  return (
    <>
      <Show when={props.error}>
        <ErrorPanel message={props.error!} retry={props.retry} />
      </Show>

      <Show when={props.loading}>
        <Loading label={props.loadingLabel} rows={props.loadingRows ?? 5} />
      </Show>

      <Show when={!props.loading && !props.error}>
        <Show
          when={!props.empty}
          fallback={
            <EmptyState
              icon={props.emptyIcon}
              title={props.emptyTitle}
              body={props.emptyBody}
            />
          }
        >
          <section class={`table-card${props.tableClass ? ` ${props.tableClass}` : ""}`}>
            <p class="table-scroll-hint">
              <Icon name="arrow-right" class="directional" size={13} />
              {t("common.scrollTable")}
            </p>
            <div class="table-scroll">{props.children}</div>
          </section>
        </Show>
      </Show>
    </>
  );
}

export function RowActionButton(props: {
  icon?: string;
  iconSize?: number;
  label: string;
  onClick: () => void;
  danger?: boolean;
  loading?: boolean;
  children?: JSX.Element;
}) {
  return (
    <button
      class={`icon-button${props.danger ? " danger-hover" : ""}`}
      onClick={props.onClick}
      disabled={props.loading}
      title={props.label}
      aria-label={props.label}
    >
      <Show
        when={props.loading}
        fallback={<Icon name={props.icon ?? "code"} size={props.iconSize ?? 17} />}
      >
        <span class="spinner" />
      </Show>
      {props.children}
    </button>
  );
}
