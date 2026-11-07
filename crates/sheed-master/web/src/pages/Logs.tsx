import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { JournalCounts, JournalEntry, Manifest } from "../types";
import { Icon } from "../components/Icon";
import { LogModal } from "../components/LogModal";
import { ErrorPanel, Loading } from "../components/ui";
import { dateTime, num, t, tOr } from "../i18n";

export function Logs(props: { manifest: Manifest; refresh: number }) {
  const [entries, setEntries] = createSignal<JournalEntry[]>([]);
  const [counts, setCounts] = createSignal<JournalCounts>({
    job: 0,
    action: 0,
    schedule: 0,
    backup: 0,
    system: 0,
    errors: 0,
  });
  const [source, setSource] = createSignal("all");
  const [level, setLevel] = createSignal("all");
  const [query, setQuery] = createSignal("");
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selected, setSelected] = createSignal<JournalEntry | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const response = await runAction<{
        entries: JournalEntry[];
        counts: JournalCounts;
        next_cursor: number | null;
      }>("journal.list", {
        source: source(),
        level: level(),
        query: query().trim() || undefined,
        limit: 200,
      });
      setEntries(response.entries);
      setCounts(response.counts);
    } catch (cause) {
      setError(errorMessage(cause));
      setEntries([]);
    } finally {
      setLoading(false);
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
  createEffect(
    on(
      () => [source(), level()],
      () => void load(),
      { defer: true },
    ),
  );

  const otherCount = () => counts().schedule + counts().backup + counts().system;

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="receipt" size={14} /> {t("logs.eyebrow")}</div>
          <h1>{t("nav.logs")}</h1>
          <p class="muted">{t("logs.subtitle")}</p>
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
          </select>
        </label>
        <label class="page-size">
          <Icon name="alert" size={14} />
          {t("logs.filterLevel")}
          <select value={level()} onChange={(event) => setLevel(event.currentTarget.value)}>
            <option value="all">{t("logs.allLevels")}</option>
            <option value="info">{t("logs.level.info")}</option>
            <option value="warn">{t("logs.level.warn")}</option>
            <option value="error">{t("logs.level.error")}</option>
          </select>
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
        <CountCard icon="alert" label={t("logs.countErrors")} value={counts().errors} tone="danger" />
        <CountCard icon="receipt" label={t("logs.countOther")} value={otherCount()} />
      </section>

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
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </section>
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
