import { createEffect, createSignal, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import { navigate } from "../router";
import type { ServerStatus } from "../types";
import { Icon } from "../components/Icon";
import { ErrorPanel, Loading, relative } from "../components/ui";
import { dateTime, num, t, tOr } from "../i18n";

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
          <div class="eyebrow"><Icon name="activity" size={14} /> {t("overview.eyebrow")}</div>
          <h1>{t("overview.title")}</h1>
          <p class="muted">{t("overview.subtitle")}</p>
        </div>
        <Show when={data()}>
          {(status) => (
            <div class={`hero-status ${status().ready ? "ok" : "bad"}`}>
              <span class="status-dot" />
              {status().ready ? t("overview.serving") : t("overview.notReady")}
            </div>
          )}
        </Show>
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("overview.loading")} rows={4} />
      </Show>

      <Show when={!loading() && data()}>
        {(status) => (
          <>
            <section class="stat-grid">
              <StatCard icon="activity" label={t("overview.readiness")} value={status().ready ? t("overview.ready") : t("overview.blocked")} tone={status().ready ? "ok" : "bad"} detail={tOr(`lifecycle.${status().lifecycle.toLowerCase()}`, status().lifecycle)} />
              <StatCard icon="database" label={t("overview.database")} value={tOr(`database.${status().database}`, status().database)} tone={status().database === "ok" ? "ok" : "bad"} detail="Postgres" />
              <StatCard icon="users" label={t("overview.subscriptions")} value={num(status().subscriptions)} detail={t("overview.inThisInstance")} />
              <StatCard icon="server" label={t("overview.nodes")} value={num(status().nodes)} detail={t("overview.registered")} />
            </section>

            <section class="two-col">
              <div class="card">
                <div class="card-head">
                  <div>
                    <h2>{t("overview.runtime")}</h2>
                    <p class="muted">{t("overview.runtimeSubtitle")}</p>
                  </div>
                  <span class="pill">v{status().version}</span>
                </div>
                <dl class="detail-list">
                  <div><dt>{t("overview.lifecycle")}</dt><dd>{tOr(`lifecycle.${status().lifecycle.toLowerCase()}`, status().lifecycle)}</dd></div>
                  <div><dt>{t("overview.started")}</dt><dd>{dateTime(status().started_at)}</dd></div>
                  <div><dt>{t("overview.uptime")}</dt><dd>{relative(status().started_at)}</dd></div>
                  <div>
                    <dt>{t("overview.jobs")}</dt>
                    <dd>
                      {num(status().jobs.pending)} {t("jobs.pending").toLowerCase()} ·{" "}
                      {num(status().jobs.failed)} {t("jobs.failed").toLowerCase()}
                    </dd>
                  </div>
                  <div><dt>{t("overview.serverTime")}</dt><dd>{dateTime(status().now)}</dd></div>
                </dl>
              </div>

              <div class="card">
                <div class="card-head">
                  <div>
                    <h2>{t("overview.jumpBack")}</h2>
                    <p class="muted">{t("overview.jumpBackSubtitle")}</p>
                  </div>
                </div>
                <div class="quick-links">
                  <QuickLink icon="users" title={t("nav.subscriptions")} body={t("overview.quickSubscriptionsBody")} onClick={() => navigate("/subscriptions")} />
                  <QuickLink icon="ticket" title={t("nav.vouchers")} body={t("overview.quickVouchersBody")} onClick={() => navigate("/vouchers")} />
                  <QuickLink icon="server" title={t("nav.nodes")} body={t("overview.quickNodesBody")} onClick={() => navigate("/nodes")} />
                  <QuickLink icon="key" title={t("nav.access")} body={t("overview.quickAccessBody")} onClick={() => navigate("/access")} />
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
