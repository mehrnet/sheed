import { createEffect, createSignal, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type { ServerStatus } from "../types";
import { Icon } from "../components/Icon";
import { ErrorPanel, Loading, dateTime, relative } from "../components/ui";

export function Overview(props: { refresh: number }) {
  const [data, setData] = createSignal<ServerStatus | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);

  async function load() {
    setLoading(true);
    setError(null);
    setData(null);
    try {
      setData(await runAction<ServerStatus>("server.status", {}));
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
      <section class="hero">
        <div>
          <div class="eyebrow"><Icon name="activity" size={14} /> Control plane</div>
          <h1>Overview</h1>
          <p class="muted">Lifecycle, database reachability, and ledger size for this panel instance.</p>
        </div>
        <Show when={data()}>
          {(status) => (
            <div class={`hero-status ${status().ready ? "ok" : "bad"}`}>
              <span class="status-dot" />
              {status().ready ? "Serving" : "Not ready"}
            </div>
          )}
        </Show>
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label="Loading server status" rows={4} />
      </Show>

      <Show when={!loading() && data()}>
        {(status) => (
          <>
            <section class="stat-grid">
              <StatCard icon="activity" label="Readiness" value={status().ready ? "Ready" : "Blocked"} tone={status().ready ? "ok" : "bad"} detail={status().lifecycle} />
              <StatCard icon="database" label="Database" value={status().database} tone={status().database === "ok" ? "ok" : "bad"} detail="Postgres" />
              <StatCard icon="users" label="Subscriptions" value={status().subscriptions.toLocaleString()} detail="in this instance" />
              <StatCard icon="server" label="Nodes" value={status().nodes.toLocaleString()} detail="registered" />
            </section>

            <section class="two-col">
              <div class="card">
                <div class="card-head">
                  <div>
                    <h2>Runtime</h2>
                    <p class="muted">Process and clock details.</p>
                  </div>
                  <span class="pill">v{status().version}</span>
                </div>
                <dl class="detail-list">
                  <div><dt>Lifecycle</dt><dd>{status().lifecycle}</dd></div>
                  <div><dt>Started</dt><dd>{dateTime(status().started_at)}</dd></div>
                  <div><dt>Uptime</dt><dd>{relative(status().started_at)}</dd></div>
                  <div><dt>Server time</dt><dd>{dateTime(status().now)}</dd></div>
                </dl>
              </div>

              <div class="card">
                <div class="card-head">
                  <div>
                    <h2>Jump back in</h2>
                    <p class="muted">Each category is a nav item.</p>
                  </div>
                </div>
                <div class="quick-links">
                  <QuickLink icon="users" title="Subscriptions" body="Search, inspect, and credit subscriptions." onClick={() => navigate("/subscriptions")} />
                  <QuickLink icon="ticket" title="Vouchers" body="Redeem a muv token." onClick={() => navigate("/vouchers")} />
                  <QuickLink icon="server" title="Nodes" body="Provision, revoke, and drain." onClick={() => navigate("/nodes")} />
                  <QuickLink icon="key" title="Access" body="Create API tokens." onClick={() => navigate("/access")} />
                </div>
              </div>
            </section>
          </>
        )}
      </Show>
    </div>
  );
}

function StatCard(props: { icon: string; label: string; value: string; detail: string; tone?: "ok" | "bad" }) {
  return (
    <div class="stat-card">
      <div class={`stat-icon ${props.tone ?? ""}`}><Icon name={props.icon} size={20} /></div>
      <div class="stat-label">{props.label}</div>
      <div class={`stat-value ${props.tone ?? ""}`}>{props.value}</div>
      <div class="stat-detail">{props.detail}</div>
    </div>
  );
}

function QuickLink(props: { icon: string; title: string; body: string; onClick: () => void }) {
  return (
    <button class="quick-link" onClick={props.onClick}>
      <span class="quick-icon"><Icon name={props.icon} size={19} /></span>
      <span class="quick-copy"><strong>{props.title}</strong><span>{props.body}</span></span>
      <Icon name="arrow-right" size={16} />
    </button>
  );
}
