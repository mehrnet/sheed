import { createSignal, Show } from "solid-js";
import { navigate } from "../router";
import type { ActionSpec, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { ActionLauncher, launcherActions } from "../components/ActionLauncher";
import { ActionModal } from "../components/ActionModal";
import { t, tOr } from "../i18n";

export function Category(props: { category: string; manifest: Manifest }) {
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const nav = () => props.manifest.navigation.find((item) => item.id === props.category);
  const actions = () => launcherActions(props.manifest, props.category);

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
          </section>

          <Show
            when={actions().length > 0}
            fallback={<div class="empty-state"><p class="muted">{t("category.noActions")}</p></div>}
          >
            <ActionLauncher actions={actions()} onSelect={(action) => setSelectedAction(action)} />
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
