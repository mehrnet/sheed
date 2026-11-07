import { createEffect, createSignal, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, getSubscription } from "../api";
import type { SubscriptionSummary } from "../types";
import { Icon } from "./Icon";
import { ErrorPanel, Loading, bytes, centi } from "./ui";
import { dateTime, num, t } from "../i18n";

interface Detail {
  subscription_id: number;
  control_version: number;
  snapshot: unknown;
  summary: SubscriptionSummary;
}

export function SubscriptionModal(props: { id: number; refresh: number; onClose: () => void }) {
  const [data, setData] = createSignal<Detail | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);

  async function load() {
    setLoading(true);
    setError(null);
    setData(null);
    try {
      setData(await getSubscription(props.id));
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }

  createEffect(() => {
    props.refresh;
    void load();
  });

  onMount(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") props.onClose();
    };
    document.addEventListener("keydown", onKey);
    document.body.classList.add("modal-open");
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      document.body.classList.remove("modal-open");
    });
  });

  return (
    <div
      class="modal-backdrop action-backdrop"
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal detail-modal" role="dialog" aria-modal="true">
        <header class="action-modal-head">
          <span class="action-modal-icon"><Icon name="package" size={22} /></span>
          <div class="action-modal-copy">
            <div class="eyebrow">{t("subscription.eyebrow")}</div>
            <h2>{t("subscription.title")} #{props.id}</h2>
            <p>{t("subscription.snapshotSubtitle")}</p>
          </div>
          <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
            <Icon name="x" size={18} />
          </button>
        </header>

        <Show when={error()}>
          <ErrorPanel message={error()!} retry={() => void load()} />
        </Show>
        <Show when={loading()}>
          <Loading label={t("subscription.loading")} rows={4} />
        </Show>
        <Show when={!loading() && data()}>
          {(detail) => (
            <>
              <div class="detail-stat-grid">
                <DetailStat icon="wallet" label={t("subscription.balance")} value={centi(detail().summary.balance_centi)} detail={t("subscription.balanceUnit")} />
                <DetailStat icon="activity" label={t("subscription.remaining")} value={bytes(detail().summary.remaining_bytes)} detail={`${num(detail().summary.packages)} ${t("subscription.remainingUnit")}`} />
                <DetailStat icon="check" label={t("subscription.controlVersion")} value={String(detail().control_version)} detail={t("subscription.monotonic")} />
                <DetailStat icon="clock" label={t("subscription.lastEvent")} value={dateTime(detail().summary.last_event_at)} detail={t("subscription.ledgerTime")} />
              </div>
              <section class="detail-snapshot">
                <h3>{t("subscription.snapshot")}</h3>
                <pre class="json-block">{JSON.stringify(detail().snapshot, null, 2)}</pre>
              </section>
            </>
          )}
        </Show>
      </div>
    </div>
  );
}

function DetailStat(props: { icon: string; label: string; value: string; detail: string }) {
  return (
    <div class="detail-stat">
      <span class="detail-stat-icon"><Icon name={props.icon} size={18} /></span>
      <div class="stat-label">{props.label}</div>
      <div class="detail-stat-value">{props.value}</div>
      <div class="stat-detail">{props.detail}</div>
    </div>
  );
}
