import { createEffect, createSignal, onCleanup, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { Manifest, PanelUpdateStatus, ServerStatus, UpdateJob } from "../types";
import { navigate } from "../router";
import { ExtraActions } from "../components/ExtraActions";
import { ActionModalHost } from "../components/ActionPage";
import { createActionState } from "../actionPage";
import { Icon } from "../components/Icon";
import { PageHeader } from "../components/PageHeader";
import { ErrorPanel, Loading } from "../components/ui";
import { UpdateProgress } from "../components/UpdateProgress";
import { dateTime, elapsed, num, t, tOr } from "../i18n";
import { showToast } from "../toast";

const ACTIVE_UPDATE_STATUSES = new Set(["queued", "preparing", "downloading", "verifying", "installing", "restarting"]);

function jobIsActive(job: UpdateJob | null | undefined): boolean {
  return !!job && ACTIVE_UPDATE_STATUSES.has(job.status);
}

export function Overview(props: { refresh: number; manifest: Manifest }) {
  const actions = createActionState(() => props.manifest);
  const [data, setData] = createSignal<ServerStatus | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [busy, setBusy] = createSignal<string | null>(null);
  const [mirrorUrl, setMirrorUrl] = createSignal("");
  let mirrorDirty = false;
  let pollTimer: number | undefined;

  function clearPoll() {
    if (pollTimer !== undefined) {
      window.clearTimeout(pollTimer);
      pollTimer = undefined;
    }
  }

  function schedulePoll(job: UpdateJob | null | undefined, delay = 1500) {
    clearPoll();
    if (jobIsActive(job)) {
      pollTimer = window.setTimeout(() => void load(true), delay);
    }
  }

  function applyUpdate(status: PanelUpdateStatus) {
    setData((current) => (current ? { ...current, update: status } : current));
    if (!mirrorDirty) setMirrorUrl(status.mirror_url ?? "");
    schedulePoll(status.job);
  }

  async function load(quiet = false) {
    if (!quiet) {
      setLoading(true);
      setError(null);
      setData(null);
    }
    try {
      const next = await runAction<ServerStatus>("server.status", {});
      setData(next);
      setError(null);
      if (!mirrorDirty) setMirrorUrl(next.update.mirror_url ?? "");
      schedulePoll(next.update.job);
    } catch (cause) {
      if (!quiet || !data()) setError(errorMessage(cause));
      const currentJob = data()?.update.job;
      if (jobIsActive(currentJob)) schedulePoll(currentJob, 2000);
    } finally {
      if (!quiet) setLoading(false);
    }
  }

  async function checkUpdate() {
    setBusy("check");
    try {
      const status = await runAction<PanelUpdateStatus>("panel.update.check", {});
      applyUpdate(status);
      setError(null);
    } catch (cause) {
      showToast(errorMessage(cause), { tone: "danger", duration: 5_000 });
    } finally {
      setBusy(null);
    }
  }

  async function saveMirror() {
    setBusy("mirror");
    try {
      const status = await runAction<PanelUpdateStatus>("panel.update.set_mirror", {
        mirror_url: mirrorUrl().trim(),
      });
      mirrorDirty = false;
      applyUpdate(status);
      showToast(t("updates.mirrorSaved"), { duration: 2_500 });
    } catch (cause) {
      showToast(errorMessage(cause), { tone: "danger", duration: 5_000 });
    } finally {
      setBusy(null);
    }
  }

  createEffect(() => {
    props.refresh;
    void load();
  });
  onCleanup(clearPoll);

  return (
    <div class="stack">
      <PageHeader title={t("overview.title")}>
        <ExtraActions
          manifest={props.manifest}
          ids={["notifications.send"]}
          onExecuted={() => void load(true)}
        />
      </PageHeader>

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
                </div>
                <dl class="detail-list">
                  <div><dt>{t("overview.lifecycle")}</dt><dd>{tOr(`lifecycle.${status().lifecycle.toLowerCase()}`, status().lifecycle)}</dd></div>
                  <div><dt>{t("overview.started")}</dt><dd>{dateTime(status().started_at)}</dd></div>
                  <div><dt>{t("overview.uptime")}</dt><dd>{elapsed(status().started_at)}</dd></div>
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
                  <QuickLink icon="users" title={t("nav.subscriptions")} body={t("overview.quickSubscriptionsBody")} onClick={() => navigate("/users")} />
                  <QuickLink icon="ticket" title={t("nav.vouchers")} body={t("overview.quickVouchersBody")} onClick={() => navigate("/vouchers")} />
                  <QuickLink icon="server" title={t("nav.nodes")} body={t("overview.quickNodesBody")} onClick={() => navigate("/nodes")} />
                </div>
              </div>
            </section>

            <section class="card update-card">
              <div class="card-head">
                <div>
                  <h2>{t("updates.title")}</h2>
                  <p class="muted">{t("updates.subtitle")}</p>
                </div>
                <div class="row-actions">
                  <button class="secondary compact" disabled={busy() !== null} onClick={() => void checkUpdate()}>
                    <Icon name="refresh" size={15} /> {busy() === "check" ? t("updates.checking") : t("updates.check")}
                  </button>
                  <Show when={status().update.update_available && actions.action("panel.update.start")}>
                    {(action) => (
                      <button class="primary compact" disabled={busy() !== null || jobIsActive(status().update.job)} onClick={() => actions.open(action())}>
                        <Icon name="download" size={15} /> {t("updates.updatePanel")}
                      </button>
                    )}
                  </Show>
                </div>
              </div>

              <dl class="detail-list">
                <div><dt>{t("updates.currentVersion")}</dt><dd>v{status().update.current_version}</dd></div>
                <div>
                  <dt>{t("updates.latestVersion")}</dt>
                  <dd>
                    <Show when={status().update.latest_version} fallback={<span class="muted">{t("updates.notChecked")}</span>}>
                      {(version) => (
                        <>
                          v{version()}
                          <Show when={status().update.release_url}>
                            {" · "}
                            <a href={status().update.release_url!} target="_blank" rel="noreferrer">{t("updates.releasePage")}</a>
                          </Show>
                        </>
                      )}
                    </Show>
                  </dd>
                </div>
                <div><dt>{t("updates.lastChecked")}</dt><dd>{status().update.checked_at ? dateTime(status().update.checked_at!) : "—"}</dd></div>
              </dl>

              <Show when={!status().update.latest_version}>
                <p class="muted small update-hint">{t("updates.neverChecked")}</p>
              </Show>
              <Show when={status().update.latest_version && status().update.update_available}>
                <p class="update-available"><Icon name="arrow-up" size={14} /> {t("updates.availableHint", { version: status().update.latest_version! })}</p>
              </Show>
              <Show when={status().update.latest_version && !status().update.update_available}>
                <p class="muted small update-hint"><Icon name="check" size={14} /> {t("updates.upToDate")}</p>
              </Show>

              <div class="update-mirror">
                <label for="update-mirror-url">{t("updates.mirror")}</label>
                <div class="update-mirror-row">
                  <input
                    id="update-mirror-url"
                    type="text"
                    value={mirrorUrl()}
                    placeholder={t("updates.mirrorPlaceholder")}
                    onInput={(event) => {
                      mirrorDirty = true;
                      setMirrorUrl(event.currentTarget.value);
                    }}
                  />
                  <button class="secondary compact" disabled={busy() !== null} onClick={() => void saveMirror()}>
                    {t("updates.saveMirror")}
                  </button>
                </div>
                <p class="muted small">{t("updates.mirrorHint")}</p>
              </div>

              <Show when={status().update.job}>
                {(job) => <UpdateProgress job={job()} />}
              </Show>
            </section>
          </>
        )}
      </Show>

      <ActionModalHost
        action={actions.selectedAction()}
        initial={actions.initial()}
        onClose={actions.close}
        onExecuted={() => {
          actions.close();
          void load(true);
        }}
      />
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
      <Icon name="arrow-right" class="directional" size={16} />
    </button>
  );
}
