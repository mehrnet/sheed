import { createEffect, createSignal, Show } from "solid-js";
import { errorMessage, getSubscription } from "../api";
import { navigate } from "../router";
import type { SubscriptionSummary } from "../types";
import { Icon } from "../components/Icon";
import { ErrorPanel, Loading, bytes, centi, dateTime } from "../components/ui";

interface Detail {
  subscription_id: number;
  control_version: number;
  snapshot: unknown;
  summary: SubscriptionSummary;
}

export function SubscriptionDetail(props: { id: string; refresh: number }) {
  const [data, setData] = createSignal<Detail | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);

  async function load() {
    setLoading(true);
    setError(null);
    setData(null);
    const id = Number(props.id);
    if (!Number.isInteger(id) || id < 0) {
      setError("Invalid subscription id");
      setLoading(false);
      return;
    }
    try {
      setData(await getSubscription(id));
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

  return (
    <div class="stack">
      <button class="back-link" onClick={() => navigate("/subscriptions")}>
        <Icon name="chevron-left" size={16} /> Subscriptions
      </button>

      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="package" size={14} /> Subscription</div>
          <h1>#{props.id}</h1>
        </div>
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label="Loading subscription" rows={4} />
      </Show>

      <Show when={!loading() && data()}>
        {(detail) => (
          <>
            <section class="stat-grid">
              <div class="stat-card">
                <div class="stat-icon"><Icon name="package" size={20} /></div>
                <div class="stat-label">Balance</div>
                <div class="stat-value">{centi(detail().summary.balance_centi)}</div>
                <div class="stat-detail">centi units</div>
              </div>
              <div class="stat-card">
                <div class="stat-icon"><Icon name="activity" size={20} /></div>
                <div class="stat-label">Remaining</div>
                <div class="stat-value">{bytes(detail().summary.remaining_bytes)}</div>
                <div class="stat-detail">{detail().summary.packages} packages</div>
              </div>
              <div class="stat-card">
                <div class="stat-icon"><Icon name="check" size={20} /></div>
                <div class="stat-label">Control version</div>
                <div class="stat-value">{detail().control_version}</div>
                <div class="stat-detail">monotonic</div>
              </div>
              <div class="stat-card">
                <div class="stat-icon"><Icon name="clock" size={20} /></div>
                <div class="stat-label">Last event</div>
                <div class="stat-value small">{dateTime(detail().summary.last_event_at)}</div>
                <div class="stat-detail">ledger time</div>
              </div>
            </section>

            <section class="card">
              <div class="card-head">
                <div>
                  <h2>Persisted snapshot</h2>
                  <p class="muted">The exact engine state stored in Postgres.</p>
                </div>
              </div>
              <pre class="json-block">{JSON.stringify(detail().snapshot, null, 2)}</pre>
            </section>
          </>
        )}
      </Show>
    </div>
  );
}
