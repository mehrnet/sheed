import { createEffect, createSignal, For, on, onMount, Show } from "solid-js";
import { errorMessage, runAction } from "../api";
import type { JournalCounts, JournalEntry, Manifest } from "../types";
import { ExtraActions } from "../components/ExtraActions";
import { Icon } from "../components/Icon";
import { LogModal } from "../components/LogModal";
import { ErrorPanel, Loading } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { logsHintDetails } from "../hints";
import { navigate, path, readLogsRoute, logsPath, type LogsRoute } from "../router";
import { copyText } from "../clipboard";
import { dateTime, num, t, tOr } from "../i18n";

const PAGE_SIZE = 100;
const LIVE_REFRESH_MS = 5_000;
const LIVE_MAX_ROWS = 500;
const LEVELS = ["trace", "debug", "info", "warn", "error"] as const;

function latinDigits(value: string): string {
  return value
    .replace(/[۰-۹]/g, (digit) => String("۰۱۲۳۴۵۶۷۸۹".indexOf(digit)))
    .replace(/[٠-٩]/g, (digit) => String("٠١٢٣٤٥٦٧٨٩".indexOf(digit)));
}

function normalizeDateInput(value: string): string | null {
  const text = latinDigits(value.trim())
    .replaceAll("/", "-")
    .replace(" ", "T");
  if (!text) return null;
  const match = text.match(
    /^(\d{4})-(\d{1,2})-(\d{1,2})T(\d{1,2}):(\d{2})(?::(\d{2}))?$/,
  );
  if (!match) return null;
  const [, year, month, day, hour, minute, second = "00"] = match;
  const normalized = `${year}-${month.padStart(2, "0")}-${day.padStart(2, "0")}T${hour.padStart(2, "0")}:${minute}:${second}`;
  return Number.isFinite(new Date(normalized).getTime()) ? normalized : null;
}

function dateSeconds(value: string): number | undefined {
  const normalized = normalizeDateInput(value);
  if (!normalized) return undefined;
  const time = new Date(normalized).getTime();
  return Number.isFinite(time) ? Math.floor(time / 1000) : undefined;
}

export function Logs(props: { manifest: Manifest; refresh: number; active: boolean }) {
  const initialRoute = readLogsRoute();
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
  const [scope, setScope] = createSignal(initialRoute.scope);
  const [source, setSource] = createSignal(initialRoute.source);
  const [levels, setLevels] = createSignal<string[]>(initialRoute.levels);
  const [query, setQuery] = createSignal(initialRoute.query);
  const [fullText, setFullText] = createSignal(initialRoute.fullText);
  const [sort, setSort] = createSignal(initialRoute.sort);
  const [saved, setSaved] = createSignal<SavedFilter[]>([]);
  const [savedName, setSavedName] = createSignal("");
  const [paused, setPaused] = createSignal(false);
  const [newIds, setNewIds] = createSignal<Set<number>>(new Set<number>());
  const [selectedIds, setSelectedIds] = createSignal<Set<number>>(new Set<number>());
  const [verifyArchive, setVerifyArchive] = createSignal(false);
  const [actor, setActor] = createSignal(initialRoute.actor);
  const [since, setSince] = createSignal(initialRoute.since);
  const [until, setUntil] = createSignal(initialRoute.until);
  const [cursor, setCursor] = createSignal<number | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [loadingMore, setLoadingMore] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [selected, setSelected] = createSignal<JournalEntry | null>(null);
  const [verifyResult, setVerifyResult] = createSignal<{ valid: boolean; checked: number; first: number | null } | null>(null);

  function inputFor(pageCursor: number | null) {
    const sinceSeconds = since() ? dateSeconds(since()) : undefined;
    const untilSeconds = until() ? dateSeconds(until()) : undefined;
    return {
      source: source(),
      levels: levels().length > 0 ? levels().join(",") : undefined,
      query: query().trim() || undefined,
      full_text: fullText() || undefined,
      sort: sort(),
      actor: actor().trim() || undefined,
      since: Number.isFinite(sinceSeconds) ? sinceSeconds : undefined,
      until: Number.isFinite(untilSeconds) ? untilSeconds : undefined,
      limit: PAGE_SIZE,
      ...(pageCursor ? { cursor: pageCursor } : {}),
    };
  }

  /**
   * Merge a fetched page into the current list while reusing the existing
   * object for every row that is still present. Solid's `<For>` is keyed by
   * reference, so reusing objects means unchanged rows are not torn down and
   * re-created on every poll: only genuinely new rows mount.
   */
  function mergeEntries(
    current: JournalEntry[],
    incoming: JournalEntry[],
    keepExisting: boolean,
    cap?: number,
  ): JournalEntry[] {
    const byId = new Map(current.map((entry) => [entry.log_id, entry]));
    const seen = new Set<number>();
    const merged: JournalEntry[] = [];
    for (const entry of incoming) {
      if (seen.has(entry.log_id)) continue;
      seen.add(entry.log_id);
      merged.push(byId.get(entry.log_id) ?? entry);
    }
    if (keepExisting) {
      for (const entry of current) {
        if (seen.has(entry.log_id)) continue;
        seen.add(entry.log_id);
        merged.push(entry);
      }
    }
    const ascending = sort() === "asc";
    merged.sort((left, right) =>
      ascending ? left.log_id - right.log_id : right.log_id - left.log_id,
    );
    if (cap && merged.length > cap) {
      // Drop the oldest rows so a long-lived live tail stays bounded.
      if (ascending) merged.splice(0, merged.length - cap);
      else merged.length = cap;
    }
    return merged;
  }

  // Coalesce overlapping live refreshes: events and the poll timer can fire
  // together, and a burst of identical queries is both slow and pointless.
  let liveInFlight = false;
  // Bumped by full loads so a live response from the previous filter cannot
  // merge stale rows into the new result.
  let loadEpoch = 0;

  async function fetchPage(pageCursor: number | null, append: boolean, markNew = false) {
    // A live refresh merges new rows into the list instead of replacing it.
    const live = markNew && !append;
    if (live && liveInFlight) return;
    const requestEpoch = live ? loadEpoch : ++loadEpoch;
    if (live) liveInFlight = true;
    // Only show the skeleton when there is nothing to keep on screen.
    const showSkeleton = !append && !live && entries().length === 0;
    if (append) setLoadingMore(true);
    else if (showSkeleton) setLoading(true);
    setError(null);
    try {
      const response = await runAction<{
        entries: JournalEntry[];
        counts: JournalCounts;
        next_cursor: number | null;
      }>(scope() === "archive" ? "journal.archive" : "journal.list", inputFor(pageCursor));
      if (requestEpoch !== loadEpoch) return;
      if (live) {
        const previous = new Set(entries().map((entry) => entry.log_id));
        const fresh = response.entries
          .filter((entry) => !previous.has(entry.log_id))
          .map((entry) => entry.log_id);
        if (fresh.length > 0) {
          setNewIds(new Set(fresh));
          window.setTimeout(() => setNewIds(new Set<number>()), 8_000);
        }
        setEntries((current) =>
          mergeEntries(current, response.entries, true, LIVE_MAX_ROWS),
        );
        // Keep the cursor the user has paged to; only advance it on the first
        // page so "load older" still works after a live refresh.
        if (cursor() === null) setCursor(response.next_cursor);
      } else {
        if (!append) setNewIds(new Set<number>());
        setEntries((current) => mergeEntries(current, response.entries, append));
        setCursor(response.next_cursor);
      }
      setCounts(response.counts);
    } catch (cause) {
      setError(errorMessage(cause));
      // Never blank the table because a background poll failed.
      if (!append && !live && entries().length === 0) setEntries([]);
    } finally {
      if (live) liveInFlight = false;
      setLoading(false);
      setLoadingMore(false);
    }
  }

  function currentRoute(): LogsRoute {
    return {
      scope: scope(),
      source: source(),
      levels: levels(),
      query: query(),
      fullText: fullText(),
      sort: sort(),
      actor: actor(),
      since: since(),
      until: until(),
    };
  }

  function load() {
    if (since().trim() && dateSeconds(since()) === undefined) {
      setError(t("logs.invalidDate"));
      return Promise.resolve();
    }
    if (until().trim() && dateSeconds(until()) === undefined) {
      setError(t("logs.invalidDate"));
      return Promise.resolve();
    }
    navigate(logsPath(currentRoute()), true, false);
    return fetchPage(null, false);
  }

  function loadOlder() {
    const next = cursor();
    if (next) return fetchPage(next, true);
    return Promise.resolve();
  }

  function toggleLevel(value: string) {
    setLevels((current) =>
      current.includes(value)
        ? current.filter((level) => level !== value)
        : [...current, value],
    );
  }

  async function verifyChain() {
    try {
      let cursor: number | undefined;
      let afterHash: string | undefined;
      let checked = 0;
      for (;;) {
        const result = await runAction<{
          checked: number;
          valid: boolean;
          complete: boolean;
          first_broken_id: number | null;
          next_cursor: number | null;
          last_hash: string | null;
        }>("journal.verify", {
          include_archive: verifyArchive(),
          limit: 1000,
          ...(cursor ? { cursor } : {}),
          ...(afterHash ? { after_hash: afterHash } : {}),
        });
        checked += result.checked;
        if (!result.valid) {
          setVerifyResult({ valid: false, checked, first: result.first_broken_id });
          return;
        }
        if (result.complete || !result.next_cursor) {
          setVerifyResult({ valid: true, checked, first: null });
          return;
        }
        cursor = result.next_cursor;
        afterHash = result.last_hash ?? undefined;
      }
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  function download(content: string, format: string) {
    const extension = format === "csv" ? "csv" : "jsonl";
    const type = format === "csv" ? "text/csv" : "application/x-ndjson";
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sheed-journal-${new Date().toISOString().slice(0, 19)}.${extension}`;
    link.click();
    URL.revokeObjectURL(url);
  }

  async function exportJournal() {
    try {
      const response = await runAction<{ format: string; content: string; count: number }>(
        "journal.export",
        { ...inputFor(null), scope: scope(), limit: 1000 },
      );
      download(response.content, response.format);
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  async function exportSelected() {
    const ids = [...selectedIds()];
    if (ids.length === 0) return;
    try {
      const response = await runAction<{ format: string; content: string; count: number }>(
        "journal.export",
        { ids, format: "jsonl", limit: ids.length },
      );
      download(response.content, "jsonl");
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  function toggleSelected(id: number) {
    setSelectedIds((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAll() {
    const ids = entries().map((entry) => entry.log_id);
    if (ids.every((id) => selectedIds().has(id))) {
      setSelectedIds(new Set<number>());
    } else {
      setSelectedIds(new Set(ids));
    }
  }

  onMount(() => {
    try {
      const stored = localStorage.getItem(SAVED_FILTERS_KEY);
      if (stored) setSaved(JSON.parse(stored) as SavedFilter[]);
    } catch {
      setSaved([]);
    }
    void load();
    const timer = window.setInterval(() => {
      if (!props.active) return;
      if (!paused() && !selected() && scope() === "hot") {
        void fetchPage(null, false, true);
      }
    }, LIVE_REFRESH_MS);
    return () => window.clearInterval(timer);
  });

  createEffect(
    on(
      () => props.refresh,
      () => {
        // Server events (new journal rows) merge in place so the table is
        // never torn down; only fall back to a full load when it is empty.
        if (!props.active) return;
        if (scope() !== "hot" || paused() || selected()) return;
        if (entries().length > 0) void fetchPage(null, false, true);
        else void load();
      },
      { defer: true },
    ),
  );
  createEffect(
    on(
      () => props.active,
      (active) => {
        if (!active) return;
        if (scope() !== "hot" || paused() || selected()) return;
        if (entries().length > 0) void fetchPage(null, false, true);
        else void load();
      },
      { defer: true },
    ),
  );
  createEffect(
    on(
      () => [scope(), source(), levels()],
      () => void load(),
      { defer: true },
    ),
  );

  createEffect(
    on(
      path,
      () => {
        const route = readLogsRoute();
        const current = currentRoute();
        if (JSON.stringify(route) === JSON.stringify(current)) return;
        setScope(route.scope);
        setSource(route.source);
        setLevels(route.levels);
        setQuery(route.query);
        setFullText(route.fullText);
        setSort(route.sort);
        setActor(route.actor);
        setSince(route.since);
        setUntil(route.until);
        void load();
      },
      { defer: true },
    ),
  );

  function saveFilter() {
    const name = window.prompt(t("logs.filterName"));
    if (!name) return;
    const entry: SavedFilter = {
      name,
      scope: scope(),
      source: source(),
      levels: levels(),
      query: query(),
      actor: actor(),
      since: since(),
      until: until(),
      fullText: fullText(),
      sort: sort(),
    };
    const next = [...saved().filter((item) => item.name !== name), entry];
    setSaved(next);
    localStorage.setItem(SAVED_FILTERS_KEY, JSON.stringify(next));
    setSavedName(name);
  }

  function applySavedFilter(name: string) {
    const entry = saved().find((item) => item.name === name);
    if (!entry) return;
    setScope(entry.scope);
    setSource(entry.source);
    // Older saved filters stored a single `level`; accept both shapes.
    if (Array.isArray(entry.levels)) setLevels(entry.levels);
    else if (entry.level && entry.level !== "all") setLevels([entry.level]);
    else setLevels([]);
    setQuery(entry.query);
    setActor(entry.actor);
    setSince(entry.since);
    setUntil(entry.until);
    setFullText(entry.fullText);
    setSort(entry.sort);
    setSavedName(name);
    void load();
  }

  const otherCount = () =>
    counts().schedule +
    counts().backup +
    counts().system +
    counts().security +
    counts().node +
    counts().alert;

  return (
    <div class="stack">
      <PageHeader
        title={t("nav.logs")}
        info={t("logs.pageInfo")}
        details={logsHintDetails()}
      >
        <Show when={selectedIds().size > 0}>
          <button class="secondary compact" onClick={() => void exportSelected()}>
            <Icon name="download" size={15} /> {t("logs.exportSelected", { count: String(selectedIds().size) })}
          </button>
        </Show>
        <button class="secondary compact" onClick={() => setPaused(!paused())}>
          <Icon name={paused() ? "play" : "pause"} size={15} /> {paused() ? t("logs.resume") : t("logs.pause")}
        </button>
        <label class="page-size log-verify-toggle">
          <input
            type="checkbox"
            checked={verifyArchive()}
            onChange={(event) => setVerifyArchive(event.currentTarget.checked)}
          />
          {t("logs.includeArchive")}
        </label>
        <button class="secondary compact" onClick={() => void verifyChain()}>
          <Icon name="shield" size={15} /> {t("logs.verify")}
        </button>
        <button class="secondary compact" onClick={() => void exportJournal()}>
          <Icon name="download" size={15} /> {t("logs.export")}
        </button>
        <ExtraActions
          manifest={props.manifest}
          ids={[
            "alerts.list",
            "alerts.ack",
            "jobs.list",
            "journal.checkpoint",
            "journal.checkpoints",
            "journal.prune",
            "system.backup",
          ]}
          onExecuted={() => void load()}
        />
        <button
          class="icon-button"
          onClick={() => void load()}
          title={t("common.refresh")}
          aria-label={t("common.refresh")}
        >
          <Icon name="refresh" size={17} />
        </button>
      </PageHeader>

      <section class="log-filter-bar">
        <label class="page-size">
          <Icon name="database" size={14} />
          {t("logs.scope")}
          <select value={scope()} onChange={(event) => setScope(event.currentTarget.value)}>
            <option value="hot">{t("logs.hot")}</option>
            <option value="archive">{t("logs.archive")}</option>
          </select>
        </label>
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
        <div class="log-level-filter">
          <span class="page-size log-level-label">
            <Icon name="alert" size={14} />
            {t("logs.filterLevel")}
          </span>
          <div class="log-level-toggles" role="group" aria-label={t("logs.filterLevel")}>
            <For each={LEVELS}>
              {(value) => (
                <button
                  type="button"
                  class={`log-level-toggle ${value} ${levels().includes(value) ? "active" : ""}`}
                  aria-pressed={levels().includes(value)}
                  onClick={() => toggleLevel(value)}
                >
                  {tOr(`logs.level.${value}`, value)}
                </button>
              )}
            </For>
            <button
              type="button"
              class={`log-level-toggle all ${levels().length === 0 ? "active" : ""}`}
              aria-pressed={levels().length === 0}
              onClick={() => setLevels([])}
            >
              {t("logs.allLevels")}
            </button>
          </div>
        </div>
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
            class="filter-input date-filter"
            type="text"
            placeholder={t("logs.datePlaceholder")}
            value={since()}
            onInput={(event) => setSince(event.currentTarget.value)}
          />
        </label>
        <label class="page-size">
          <Icon name="clock" size={14} />
          {t("logs.until")}
          <input
            class="filter-input date-filter"
            type="text"
            placeholder={t("logs.datePlaceholder")}
            value={until()}
            onInput={(event) => setUntil(event.currentTarget.value)}
          />
        </label>
        <label class="page-size">
          <Icon name="search" size={14} />
          {t("logs.fullText")}
          <input
            type="checkbox"
            checked={fullText()}
            onChange={(event) => setFullText(event.currentTarget.checked)}
          />
        </label>
        <label class="page-size">
          <Icon name="list" size={14} />
          {t("logs.sort")}
          <select value={sort()} onChange={(event) => setSort(event.currentTarget.value)}>
            <option value="desc">{t("logs.newest")}</option>
            <option value="asc">{t("logs.oldest")}</option>
          </select>
        </label>
        <label class="page-size">
          <Icon name="filter" size={14} />
          {t("logs.savedFilters")}
          <select
            value={savedName()}
            onChange={(event) => applySavedFilter(event.currentTarget.value)}
          >
            <option value="">{t("logs.noSavedFilter")}</option>
            <For each={saved()}>{(item) => <option value={item.name}>{item.name}</option>}</For>
          </select>
        </label>
        <button class="secondary compact" onClick={saveFilter}>
          <Icon name="download" size={14} /> {t("logs.saveFilter")}
        </button>
        <div class="log-search">
          <Icon name="search" size={15} />
          <input
            aria-label={t("logs.search")}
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

      <p class="muted log-scope-hint">
        {scope() === "hot" ? t("logs.hotHint") : t("logs.archiveHint")}
      </p>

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
            <p class="table-scroll-hint">
              <Icon name="arrow-right" class="directional" size={13} />
              {t("common.scrollTable")}
            </p>
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th class="log-select-col">
                      <input
                        type="checkbox"
                        checked={entries().length > 0 && entries().every((entry) => selectedIds().has(entry.log_id))}
                        onChange={toggleAll}
                        aria-label={t("logs.selectAll")}
                      />
                    </th>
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
                      <tr
                        class={`job-row ${newIds().has(entry.log_id) ? "log-row-new" : ""}`}
                        onClick={() => setSelected(entry)}
                      >
                        <td class="log-select-col">
                          <input
                            type="checkbox"
                            checked={selectedIds().has(entry.log_id)}
                            onClick={(event) => event.stopPropagation()}
                            onChange={() => toggleSelected(entry.log_id)}
                            aria-label={t("logs.selectRow")}
                          />
                        </td>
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
                          <span class="copy-value">
                            <span class="mono log-request-id" title={entry.request_id ?? ""}>
                              {entry.request_id ? entry.request_id.slice(0, 12) : "—"}
                            </span>
                            <Show when={entry.request_id}>
                              <button
                                class="icon-button copy-inline"
                                onClick={(event) => {
                                  event.stopPropagation();
                                  void copyText(entry.request_id!);
                                }}
                                title={t("common.copy")}
                                aria-label={t("common.copy")}
                              >
                                <Icon name="copy" size={13} />
                              </button>
                            </Show>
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

const SAVED_FILTERS_KEY = "sheed_log_filters";

interface SavedFilter {
  name: string;
  scope: string;
  source: string;
  levels: string[];
  /** Legacy single-level shape, still read when loading old filters. */
  level?: string;
  query: string;
  actor: string;
  since: string;
  until: string;
  fullText: boolean;
  sort: string;
}
