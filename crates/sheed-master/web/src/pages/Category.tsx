import { createSignal, For, Show } from "solid-js";
import { navigate } from "../router";
import type { ActionSpec, Manifest } from "../types";
import { Icon, actionIcon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { t, tOr } from "../i18n";

export function Category(props: { category: string; manifest: Manifest }) {
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const nav = () => props.manifest.navigation.find((item) => item.id === props.category);
  const actions = () =>
    props.manifest.actions.filter(
      (action) =>
        action.category === props.category &&
        !action.safe &&
        !action.id.startsWith("subscriptions.batch_") &&
        !action.id.startsWith("subscriptions.void_"),
    );
  const primary = () => actions()[0];
  const rest = () => actions().slice(1);

  return (
    <Show
      when={nav()}
      fallback={<NotFound title={t("category.notFound")} body={t("category.notFoundBody", { category: props.category })} />}
    >
      {(item) => (
        <div class="stack">
          <section class="page-head">
            <div>
              <div class="eyebrow"><Icon name={item().icon} size={14} /> {t("category.eyebrow")}</div>
              <h1>{tOr(`nav.${item().id}`, item().label)}</h1>
              <p class="muted">{categoryBlurb(item().id)}</p>
            </div>
            <div class="page-actions">
              <Show when={primary()}>
                {(action) => (
                  <button class="primary" onClick={() => setSelectedAction(action())}>
                    <Icon name={actionIcon(action().id)} size={16} />
                    {tOr(`actions.${action().id}.title`, action().title)}
                  </button>
                )}
              </Show>
              <Show when={rest().length > 0}>
                <Menu title={t("common.moreActions")}>
                  <For each={rest()}>
                    {(action) => (
                      <button class="menu-item" onClick={() => setSelectedAction(action)}>
                        <Icon name={actionIcon(action.id)} size={15} />
                        {tOr(`actions.${action.id}.title`, action.title)}
                      </button>
                    )}
                  </For>
                </Menu>
              </Show>
            </div>
          </section>

          <Show
            when={actions().length > 0}
            fallback={<div class="empty-state"><p class="muted">{t("category.noActions")}</p></div>}
          >
            <div class="card">
              <div class="card-head">
                <div>
                  <h2>{t("common.actions")}</h2>
                  <p class="muted">{t("category.actionsHint")}</p>
                </div>
              </div>
              <div class="quick-links">
                <For each={actions()}>
                  {(action) => (
                    <button class="quick-link" onClick={() => setSelectedAction(action)}>
                      <span class="quick-icon"><Icon name={actionIcon(action.id)} size={18} /></span>
                      <span class="quick-copy">
                        <strong>{tOr(`actions.${action.id}.title`, action.title)}</strong>
                        <span>{tOr(`actions.${action.id}.description`, action.description)}</span>
                      </span>
                      <Icon name="arrow-right" size={15} />
                    </button>
                  )}
                </For>
              </div>
            </div>
          </Show>

          <Show when={selectedAction()}>
            {(action) => (
              <ActionModal
                action={action()}
                onClose={() => setSelectedAction(null)}
                onExecuted={() => undefined}
              />
            )}
          </Show>
        </div>
      )}
    </Show>
  );
}

function categoryBlurb(id: string): string {
  switch (id) {
    case "vouchers": return t("category.blurbVouchers");
    case "nodes": return t("category.blurbNodes");
    case "access": return t("category.blurbAccess");
    default: return t("category.blurbDefault");
  }
}

export function NotFound(props: { title?: string; body?: string }) {
  return (
    <div class="empty-state">
      <div class="empty-icon"><Icon name="alert" size={28} /></div>
      <h3>{props.title ?? t("app.pageNotFound")}</h3>
      <p>{props.body ?? t("app.routeNotFound")}</p>
      <button class="primary" onClick={() => navigate("/")}>{t("app.backToOverview")}</button>
    </div>
  );
}
