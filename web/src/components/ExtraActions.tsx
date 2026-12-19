import { For, Show } from "solid-js";
import type { Manifest } from "../types";
import { ActionModalHost } from "./ActionPage";
import { createActionState } from "../actionPage";
import { Icon, actionIcon } from "./Icon";
import { Menu } from "./Menu";
import { t, tOr } from "../i18n";

/**
 * Manifest-driven overflow menu for actions that are exposed by the API and
 * on this page's category but do not need a dedicated button. Keeping these
 * action ids here makes the UI/API parity test explicit.
 */
export function ExtraActions(props: {
  manifest: Manifest;
  ids: string[];
  onExecuted?: () => void;
}) {
  const actionsState = createActionState(() => props.manifest);
  const { selectedAction, open, close } = actionsState;
  const actions = () =>
    props.ids.flatMap((id) => {
      const action = actionsState.action(id);
      return action ? [action] : [];
    });

  return (
    <Show when={actions().length > 0}>
      <Menu title={t("common.moreActions")}>
        <For each={actions()}>
          {(action) => (
            <button class="menu-item" onClick={() => open(action)}>
              <Icon name={actionIcon(action.id)} size={15} />
              {tOr(`actions.${action.id}.title`, action.title)}
            </button>
          )}
        </For>
      </Menu>
      <ActionModalHost
        action={selectedAction()}
        onClose={close}
        onExecuted={() => props.onExecuted?.()}
      />
    </Show>
  );
}
