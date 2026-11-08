import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { AlertState, JournalEntry, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { ErrorPanel, Loading } from "../components/ui";
import { dateTime, t, tOr } from "../i18n";
import { showToast } from "../toast";

export function Alerts(props: { manifest: Manifest; refresh: number }) {
  const [alerts, setAlerts] = createSignal<JournalEntry[]>([]);
  const [states, setStates] = createSignal<AlertState[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const response = await runAction<{
        alerts: JournalEntry[];
        states: AlertState[];
      }>("alerts.list", { limit: 100 });
      setAlerts(response.alerts);
      setStates(response.states);
    } catch (cause) {
      setError(errorMessage(cause));
      setAlerts([]);
      setStates([]);
    } finally {
      setLoading(false);
    }
  }

  async function acknowledge(rule: string) {
    try {
      await runAction("alerts.ack", { rule });
      showToast(t("alerts.acknowledgedToast", { rule }), { duration: 2_500 });
      await load();
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  onMount(() => void load());
  createEffect(
    on(
      () => props.refresh,
      () => void load(),
      { defer: true },
    ),
  );

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="alert" size={14} /> {t("alerts.eyebrow")}</div>
          <h1>{t("nav.alerts")}</h1>
          <p class="muted">{t("alerts.subtitle")}</p>
        </div>
        <div class="page-actions">
          <button
            class="icon-button"
            onClick={() => void load()}
            title={t("common.refresh")}
            aria-label={t("common.refresh")}
          >
            <Icon name="refresh" size={17} />
          </button>
        </div>
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("alerts.loading")} rows={4} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={states().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="check" size={28} /></div>
              <h3>{t("alerts.emptyTitle")}</h3>
              <p>{t("alerts.emptyBody")}</p>
            </div>
          }
        >
          <section class="alert-grid">
            <For each={states()}>
              {(state) => (
                <div class={`alert-card ${state.status}`}>
                  <div class="alert-card-head">
                    <span class="alert-card-icon"><Icon name="alert" size={17} /></span>
                    <strong>{state.rule}</strong>
                    <span class={`log-status ${state.status === "acknowledged" ? "success" : "running"}`}>
                      {state.status}
                    </span>
                  </div>
                  <p class="muted">
                    {t("alerts.lastFired")} {dateTime(state.last_fired_at)}
                  </p>
                  <Show when={state.acknowledged_by}>
                    <p class="muted">
                      {t("alerts.by")} {state.acknowledged_by}
                    </p>
                  </Show>
                  <Show when={state.status !== "acknowledged"}>
                    <button class="secondary compact" onClick={() => void acknowledge(state.rule)}>
                      <Icon name="check" size={15} /> {t("alerts.ack")}
                    </button>
                  </Show>
                </div>
              )}
            </For>
          </section>
        </Show>

        <section class="table-card">
          <div class="card-head">
            <div>
              <h2>{t("alerts.recent")}</h2>
              <p class="muted">{t("alerts.recentBody")}</p>
            </div>
          </div>
          <Show
            when={alerts().length > 0}
            fallback={<p class="muted alert-empty">{t("alerts.noRecent")}</p>}
          >
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("logs.colTime")}</th>
                    <th>{t("alerts.rule")}</th>
                    <th>{t("logs.colLevel")}</th>
                    <th>{t("logs.colMessage")}</th>
                    <th>{t("logs.colStatus")}</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={alerts()}>
                    {(entry) => (
                      <tr>
                        <td>{dateTime(entry.created_at)}</td>
                        <td><span class="mono">{entry.source_id ?? "—"}</span></td>
                        <td>
                          <span class={`job-log-level ${entry.level}`}>
                            {tOr(`logs.level.${entry.level}`, entry.level)}
                          </span>
                        </td>
                        <td>{entry.message}</td>
                        <td>
                          <Show when={entry.status} fallback={<span class="muted">—</span>}>
                            <span class={`log-status ${entry.status}`}>{entry.status}</span>
                          </Show>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </Show>
        </section>
      </Show>
    </div>
  );
}
