import { Show } from "solid-js";
import type { ActionSpec } from "../types";
import { Icon } from "./Icon";
import { Menu } from "./Menu";
import { PageHeader } from "./PageHeader";
import type { HintDetails } from "./InfoHint";
import { t, tOr } from "../i18n";

export function CatalogHeader(props: {
  title: string;
  info: string;
  details?: HintDetails;
  primaryAction?: ActionSpec;
  onCreate: () => void;
  onRefresh: () => void;
}) {
  return (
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
  );
}
