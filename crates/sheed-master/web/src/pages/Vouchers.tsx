import { createSignal, Show } from "solid-js";
import type { ActionSpec, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { ActionModal } from "../components/ActionModal";
import { t, tOr } from "../i18n";

export function Vouchers(props: { manifest: Manifest }) {
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const redeemAction = () => props.manifest.actions.find((action) => action.id === "vouchers.redeem");

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="ticket" size={14} /> {t("vouchers.eyebrow")}</div>
          <h1>{t("nav.vouchers")}</h1>
          <p class="muted">{t("vouchers.subtitle")}</p>
        </div>
        <div class="page-actions">
          <Show when={redeemAction()}>
            {(action) => (
              <button class="primary" onClick={() => setSelectedAction(action())}>
                <Icon name="ticket" size={16} />
                {tOr(`actions.${action().id}.title`, action().title)}
              </button>
            )}
          </Show>
        </div>
      </section>

      <section class="info-grid">
        <InfoCard icon="ticket" title={t("vouchers.infoTitle")} body={t("vouchers.infoBody")} />
        <InfoCard icon="wallet" title={t("vouchers.balanceTitle")} body={t("vouchers.balanceBody")} />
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
