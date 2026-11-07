import { createSignal, Show } from "solid-js";
import type { ActionSpec, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { ActionLauncher, launcherActions } from "../components/ActionLauncher";
import { ActionModal } from "../components/ActionModal";
import { t } from "../i18n";

export function Access(props: { manifest: Manifest }) {
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const actions = () => launcherActions(props.manifest, "access");

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="key" size={14} /> {t("access.eyebrow")}</div>
          <h1>{t("nav.access")}</h1>
          <p class="muted">{t("access.subtitle")}</p>
        </div>
      </section>

      <ActionLauncher actions={actions()} onSelect={(action) => setSelectedAction(action)} />

      <section class="info-grid">
        <InfoCard icon="key" title={t("access.infoTitle")} body={t("access.infoBody")} />
        <InfoCard icon="shield" title={t("access.hashingTitle")} body={t("access.hashingBody")} />
      </section>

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
  );
}

function InfoCard(props: { icon: string; title: string; body: string }) {
  return (
    <div class="card info-card">
      <span class="info-icon"><Icon name={props.icon} size={20} /></span>
      <div>
        <h3>{props.title}</h3>
        <p class="muted">{props.body}</p>
      </div>
    </div>
  );
}
