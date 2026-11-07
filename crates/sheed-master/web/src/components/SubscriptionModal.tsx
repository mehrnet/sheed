import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, getSubscription } from "../api";
import type { Manifest, SubscriptionSummary } from "../types";
import { Icon, actionIcon } from "./Icon";
import { ActionForm } from "./ActionForm";
import { ErrorPanel, Loading, bytes, centi } from "./ui";
import { dateTime, num, t, tOr } from "../i18n";

interface Detail {
  subscription_id: number;
  control_version: number;
  snapshot: unknown;
  summary: SubscriptionSummary;
}

const INTERNAL = new Set([
  "subscriptions.list",
  "subscriptions.get",
  "subscriptions.create",
  "subscriptions.create_empty",
]);

const TAB_KEYS: Record<string, string> = {
  "subscriptions.activate_quota": "subscription.tabs.quota",
  "subscriptions.activate_roaming": "subscription.tabs.roaming",
  "subscriptions.credit": "subscription.tabs.credit",
  "subscriptions.debit": "subscription.tabs.debit",
  "subscriptions.burn": "subscription.tabs.burn",
  "subscriptions.set_devices": "subscription.tabs.devices",
  "subscriptions.assign": "subscription.tabs.assign",
  "subscriptions.unassign": "subscription.tabs.unassign",
};

export function SubscriptionModal(props: {
  id: number;
  refresh: number;
  manifest: Manifest;
  onClose: () => void;
  onExecuted: () => void;
}) {
  const [data, setData] = createSignal<Detail | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [tab, setTab] = createSignal<string>("overview");

  const actions = () =>
    props.manifest.actions.filter(
      (action) =>
        action.category === "subscriptions" &&
        !INTERNAL.has(action.id) &&
        !action.id.startsWith("subscriptions.batch_"),
    );

  async function load(initialLoad = false) {
    if (initialLoad) {
      setLoading(true);
      setData(null);
    }
    setError(null);
    try {
      setData(await getSubscription(props.id));
    } catch (cause) {
      setError(errorMessage(cause));
      if (initialLoad) setData(null);
    } finally {
      if (initialLoad) setLoading(false);
    }
  }

  onMount(() => void load(true));
  createEffect(
    on(
      () => props.refresh,
      () => void load(false),
      { defer: true },
    ),
  );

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

  function selectTab(actionId: string) {
    setTab(actionId);
  }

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
          <ErrorPanel message={error()!} retry={() => void load(true)} />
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

              <nav class="tab-bar" aria-label={t("common.actions")}>
                <button
                  class={`tab-item ${tab() === "overview" ? "active" : ""}`}
                  onClick={() => selectTab("overview")}
                >
                  <Icon name="receipt" size={15} />
                  {t("subscription.tabOverview")}
                </button>
                <For each={actions()}>
                  {(action) => (
                    <button
                      class={`tab-item ${tab() === action.id ? "active" : ""}`}
                      onClick={() => selectTab(action.id)}
                    >
                      <Icon name={actionIcon(action.id)} size={15} />
                      {tOr(TAB_KEYS[action.id] ?? `actions.${action.id}.title`, action.title)}
                    </button>
                  )}
                </For>
              </nav>

              <div class="tab-panel">
                <Show
                  when={tab() !== "overview"}
                  fallback={
                    <section class="detail-snapshot">
                      <h3>{t("subscription.snapshot")}</h3>
                      <pre class="json-block">{JSON.stringify(detail().snapshot, null, 2)}</pre>
                    </section>
                  }
                >
                  {(() => {
                    const action = () => actions().find((candidate) => candidate.id === tab());
                    return (
                      <Show when={action()} fallback={<p class="muted">{t("category.noActions")}</p>}>
                        {(selected) => (
                          <ActionForm
                            action={selected()}
                            initial={{ subscription_id: props.id }}
                            hideFields={["subscription_id"]}
                            onExecuted={() => {
                              props.onExecuted();
                              void load(false);
                            }}
                          />
                        )}
                      </Show>
                    );
                  })()}
                </Show>
              </div>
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
