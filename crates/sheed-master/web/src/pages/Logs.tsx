import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { JournalCounts, JournalEntry, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { LogModal } from "../components/LogModal";
import { ErrorPanel, Loading } from "../components/ui";
import { dateTime, num, t, tOr } from "../i18n";

const PAGE_SIZE = 100;
const LIVE_REFRESH_MS = 5_000;

export function Logs(props: { manifest: Manifest; refresh: number }) {
  const [entries, setEntries] = createSignal<JournalEntry[]>([]);
  const [counts, setCounts] = createSignal<JournalCounts>({
    job: 0,
    action: 0,
    schedule: 0,
    backup: 0,
    system: 0,
    security: 0,
    node: 0,
    alert: 0,
    errors: 0,
  });
  const [source, setSource] = createSignal("all");
  const [level, setLevel] = createSignal("all");
  const [query, setQuery] = createSignal("");
  const [actor, setActor] = createSignal("");
  const [since, setSince] = createSignal("");
  const [until, setUntil] = createSignal("");
  const [cursor, setCursor] = createSignal<number | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [loadingMore, setLoadingMore] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [selected, setSelected] = createSignal<JournalEntry | null>(null);
  const [verifyResult, setVerifyResult] = createSignal<{ valid: boolean; checked: number; first: number | null } | null>(null);

  function inputFor(pageCursor: number | null) {
    const sinceSeconds = since() ? Math.floor(new Date(since()).getTime() / 1000) : undefined;
    const untilSeconds = until() ? Math.floor(new Date(until()).getTime() / 1000) : undefined;
    return {
      source: source(),
      level: level(),
      query: query().trim() || undefined,
      actor: actor().trim() || undefined,
      since: Number.isFinite(sinceSeconds) ? sinceSeconds : undefined,
      until: Number.isFinite(untilSeconds) ? untilSeconds : undefined,
      limit: PAGE_SIZE,
      ...(pageCursor ? { cursor: pageCursor } : {}),
    };
  }

  async function fetchPage(pageCursor: number | null, append: boolean) {
    if (append) setLoadingMore(true);
    else setLoading(true);
    setError(null);
    try {
      const response = await runAction<{
        entries: JournalEntry[];
        counts: JournalCounts;
        next_cursor: number | null;
      }>("journal.list", inputFor(pageCursor));
      setEntries((current) => (append ? [...current, ...response.entries] : response.entries));
      setCounts(response.counts);
      setCursor(response.next_cursor);
    } catch (cause) {
      setError(errorMessage(cause));
      if (!append) setEntries([]);
    } finally {
      setLoading(false);
      setLoadingMore(false);
    }
  }

  function load() {
    return fetchPage(null, false);
  }

  function loadOlder() {
    const next = cursor();
    if (next) return fetchPage(next, true);
    return Promise.resolve();
  }

  async function verifyChain() {
    try {
      const result = await runAction<{ checked: number; valid: boolean; first_broken_id: number | null }>(
        "journal.verify",
        {},
      );
      setVerifyResult({
        valid: result.valid,
        checked: result.checked,
        first: result.first_broken_id,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  async function exportJournal() {
    try {
      const response = await runAction<{ format: string; content: string; count: number }>(
        "journal.export",
        { ...inputFor(null), limit: 1000 },
      );
      const extension = response.format === "csv" ? "csv" : "jsonl";
      const type = response.format === "csv" ? "text/csv" : "application/x-ndjson";
      const blob = new Blob([response.content], { type });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `sheed-journal-${new Date().toISOString().slice(0, 19)}.${extension}`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  onMount(() => {
    void load();
    const timer = window.setInterval(() => {
      if (!selected()) void load();
    }, LIVE_REFRESH_MS);
    return () => window.clearInterval(timer);
  });

  createEffect(
    on(
      () => props.refresh,
      () => void load(),
      { defer: true },
    ),
  );
  createEffect(
    on(
      () => [source(), level()],
      () => void load(),
      { defer: true },
    ),
  );

  const otherCount = () =>
    counts().schedule +
    counts().backup +
    counts().system +
    counts().security +
    counts().node +
    counts().alert;

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="receipt" size={14} /> {t("logs.eyebrow")}</div>
          <h1>{t("nav.logs")}</h1>
          <p class="muted">{t("logs.subtitle")}</p>
        </div>
        <div class="page-actions">
          <button class="secondary compact" onClick={() => void verifyChain()}>
            <Icon name="shield" size={15} /> {t("logs.verify")}
          </button>
          <button class="secondary compact" onClick={() => void exportJournal()}>
            <Icon name="download" size={15} /> {t("logs.export")}
          </button>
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

      <section class="log-filter-bar">
        <label class="page-size">
          <Icon name="database" size={14} />
          {t("logs.filterSource")}
          <select value={source()} onChange={(event) => setSource(event.currentTarget.value)}>
            <option value="all">{t("logs.allSources")}</option>
            <option value="job">{t("logs.source.job")}</option>
            <option value="action">{t("logs.source.action")}</option>
            <option value="schedule">{t("logs.source.schedule")}</option>
            <option value="backup">{t("logs.source.backup")}</option>
            <option value="system">{t("logs.source.system")}</option>
            <option value="security">{t("logs.source.security")}</option>
            <option value="node">{t("logs.source.node")}</option>
            <option value="alert">{t("logs.source.alert")}</option>
          </select>
        </label>
        <label class="page-size">
          <Icon name="alert" size={14} />
          {t("logs.filterLevel")}
          <select value={level()} onChange={(event) => setLevel(event.currentTarget.value)}>
            <option value="all">{t("logs.allLevels")}</option>
            <option value="trace">{t("logs.level.trace")}</option>
            <option value="debug">{t("logs.level.debug")}</option>
            <option value="info">{t("logs.level.info")}</option>
            <option value="warn">{t("logs.level.warn")}</option>
            <option value="error">{t("logs.level.error")}</option>
          </select>
        </label>
        <label class="page-size">
          <Icon name="user" size={14} />
          {t("logs.actor")}
          <input
            class="filter-input"
            value={actor()}
            placeholder={t("logs.actorPlaceholder")}
            onInput={(event) => setActor(event.currentTarget.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") void load();
            }}
          />
        </label>
        <label class="page-size">
          <Icon name="clock" size={14} />
          {t("logs.since")}
          <input
            class="filter-input"
            type="datetime-local"
            value={since()}
            onInput={(event) => setSince(event.currentTarget.value)}
          />
        </label>
        <label class="page-size">
          <Icon name="clock" size={14} />
          {t("logs.until")}
          <input
            class="filter-input"
            type="datetime-local"
            value={until()}
            onInput={(event) => setUntil(event.currentTarget.value)}
          />
        </label>
        <div class="log-search">
          <Icon name="search" size={15} />
          <input
            value={query()}
            placeholder={t("logs.search")}
            onInput={(event) => setQuery(event.currentTarget.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") void load();
            }}
          />
          <button class="secondary compact" onClick={() => void load()}>
            {t("logs.search")}
          </button>
        </div>
      </section>

      <section class="log-count-grid">
        <CountCard icon="activity" label={t("logs.countJobs")} value={counts().job} />
        <CountCard icon="check" label={t("logs.countActions")} value={counts().action} />
        <CountCard icon="shield" label={t("logs.countSecurity")} value={counts().security} />
        <CountCard icon="alert" label={t("logs.countErrors")} value={counts().errors} tone="danger" />
        <CountCard icon="receipt" label={t("logs.countOther")} value={otherCount()} />
      </section>

      <Show when={verifyResult()}>
        {(result) => (
          <div class={`log-verify ${result().valid ? "ok" : "bad"}`} role="status">
            <Icon name={result().valid ? "check" : "alert"} size={15} />
            <span>
              {result().valid
                ? t("logs.verified", { count: num(result().checked) })
                : t("logs.verifyFailed", { id: num(result().first ?? 0) })}
            </span>
            <button class="icon-button" onClick={() => setVerifyResult(null)} aria-label={t("common.close")}>
              <Icon name="x" size={14} />
            </button>
          </div>
        )}
      </Show>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load()} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("logs.loading")} rows={5} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={entries().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="receipt" size={28} /></div>
              <h3>{t("logs.emptyTitle")}</h3>
              <p>{t("logs.emptyBody")}</p>
            </div>
          }
        >
          <section class="table-card">
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("logs.colTime")}</th>
                    <th>{t("logs.colSource")}</th>
                    <th>{t("logs.sourceId")}</th>
                    <th>{t("logs.colLevel")}</th>
                    <th>{t("logs.colMessage")}</th>
                    <th>{t("logs.colActor")}</th>
                    <th>{t("logs.client")}</th>
                    <th>{t("logs.requestId")}</th>
                    <th>{t("logs.colStatus")}</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={entries()}>
                    {(entry) => (
                      <tr class="job-row" onClick={() => setSelected(entry)}>
                        <td>{dateTime(entry.created_at)}</td>
                        <td>
                          <span class="log-source">
                            {tOr(`logs.source.${entry.source}`, entry.source)}
                          </span>
                        </td>
                        <td>
                          <span class="mono log-source-id" title={entry.source_id ?? ""}>
                            {entry.source_id ?? "—"}
                          </span>
                        </td>
                        <td>
                          <span class={`job-log-level ${entry.level}`}>
                            {tOr(`logs.level.${entry.level}`, entry.level)}
                          </span>
                        </td>
                        <td>
                          <span class="log-message-cell" title={entry.message}>
                            {entry.message}
                          </span>
                        </td>
                        <td>{entry.actor ?? "—"}</td>
                        <td>
                          <span class="log-client" title={entry.user_agent ?? ""}>
                            {entry.client_type ?? "—"}
                            {entry.client_version ? ` · ${entry.client_version}` : ""}
                          </span>
                        </td>
                        <td>
                          <span class="mono log-request-id" title={entry.request_id ?? ""}>
                            {entry.request_id ? entry.request_id.slice(0, 12) : "—"}
                          </span>
                        </td>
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
          </section>

          <Show when={cursor()}>
            <div class="log-load-more">
              <button class="secondary" disabled={loadingMore()} onClick={() => void loadOlder()}>
                <Show when={loadingMore()} fallback={<>{t("logs.loadOlder")}</>}>
                  <span class="spinner" /> {t("logs.loading")}
                </Show>
              </button>
            </div>
          </Show>
        </Show>
      </Show>

      <Show when={selected()}>
        {(entry) => (
          <LogModal
            entry={entry()}
            manifest={props.manifest}
            onClose={() => setSelected(null)}
            onReplayed={() => void load()}
          />
        )}
      </Show>
    </div>
  );
}

function CountCard(props: {
  icon: string;
  label: string;
  value: number;
  tone?: "danger";
}) {
  return (
    <div class={`job-count-card ${props.tone ?? ""}`}>
      <span class="job-count-icon"><Icon name={props.icon} size={18} /></span>
      <div>
        <div class="stat-label">{props.label}</div>
        <div class="job-count-value">{num(props.value)}</div>
      </div>
    </div>
  );
}
