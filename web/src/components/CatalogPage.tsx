import { Show, type JSX } from "solid-js";
import type { ActionSpec } from "../types";
import { Icon } from "./Icon";
import { Menu } from "./Menu";
import { PageHeader } from "./PageHeader";
import { ResourceTable } from "./ActionPage";
import type { HintDetails } from "./InfoHint";
import { t, tOr } from "../i18n";

export function CatalogPage(props: {
  title: string;
  info: string;
  details?: HintDetails;
  primaryAction?: ActionSpec;
  onCreate: () => void;
  onRefresh: () => void;
  loading: boolean;
  error: string | null;
  loadingLabel: string;
  empty: boolean;
  emptyIcon: string;
  emptyTitle: string;
  emptyBody: string;
  children: JSX.Element;
  modals?: JSX.Element;
}) {
  return (
    <div class="stack">
      <PageHeader title={props.title} info={props.info} details={props.details}>
        <Show when={props.primaryAction}>
          {(action) => (
            <button class="primary" onClick={() => props.onCreate()}>
              <Icon name="plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("common.moreActions")}>
          <button class="menu-item" onClick={() => props.onRefresh()}>
            <Icon name="refresh" size={15} /> {t("common.refresh")}
          </button>
        </Menu>
      </PageHeader>

      <ResourceTable
        loading={props.loading}
        error={props.error}
        retry={() => props.onRefresh()}
        loadingLabel={props.loadingLabel}
        empty={props.empty}
        emptyIcon={props.emptyIcon}
        emptyTitle={props.emptyTitle}
        emptyBody={props.emptyBody}
      >
        {props.children}
      </ResourceTable>

      {props.modals}
    </div>
  );
}
