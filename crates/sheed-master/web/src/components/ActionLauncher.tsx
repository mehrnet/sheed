import { For } from "solid-js";
import type { ActionSpec, Manifest } from "../types";
import { Icon, actionIcon } from "./Icon";
import { t, tOr } from "../i18n";

const INTERNAL_ACTIONS = new Set([
  "server.status",
  "subscriptions.list",
  "subscriptions.get",
  "nodes.list",
]);

export function launcherActions(manifest: Manifest, category: string): ActionSpec[] {
  return manifest.actions.filter(
    (action) =>
      action.category === category &&
      !INTERNAL_ACTIONS.has(action.id) &&
      !action.id.startsWith("subscriptions.batch_"),
  );
}

export function ActionLauncher(props: {
  actions: ActionSpec[];
  onSelect: (action: ActionSpec) => void;
}) {
  return (
    <section class="card launcher-card">
      <div class="card-head">
        <div>
          <h2>{t("common.actions")}</h2>
          <p class="muted">{t("launcher.subtitle")}</p>
        </div>
      </div>
      <div class="launcher-grid">
        <For each={props.actions}>
          {(action) => (
            <button class="launcher-tile" onClick={() => props.onSelect(action)}>
              <span class="launcher-icon"><Icon name={actionIcon(action.id)} size={19} /></span>
              <span class="launcher-copy">
                <strong>{tOr(`actions.${action.id}.title`, action.title)}</strong>
                <span>{tOr(`actions.${action.id}.description`, action.description)}</span>
              </span>
              <Icon name="chevron-right" size={15} />
            </button>
          )}
        </For>
      </div>
    </section>
  );
}
