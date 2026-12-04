import { createSignal, For, Show } from "solid-js";
import type { ActionSpec, Manifest } from "../types";
import { ActionModal } from "./ActionModal";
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
  const actions = () =>
    props.ids.flatMap((id) => {
      const action = props.manifest.actions.find((candidate) => candidate.id === id);
      return action ? [action] : [];
    });
  const [selected, setSelected] = createSignal<ActionSpec | null>(null);

  return (
    <Show when={actions().length > 0}>
      <Menu title={t("common.moreActions")}>
        <For each={actions()}>
          {(action) => (
            <button class="menu-item" onClick={() => setSelected(action)}>
              <Icon name={actionIcon(action.id)} size={15} />
              {tOr(`actions.${action.id}.title`, action.title)}
            </button>
          )}
        </For>
      </Menu>
      <Show when={selected()}>
        {(action) => (
          <ActionModal
            action={action()}
            onClose={() => setSelected(null)}
            onExecuted={() => props.onExecuted?.()}
          />
        )}
      </Show>
    </Show>
  );
}
