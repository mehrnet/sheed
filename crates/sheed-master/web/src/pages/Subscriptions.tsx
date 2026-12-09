import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, listSubscriptions, runAction } from "../api";
import type {
  ActionSpec,
  Field,
  Manifest,
  SubscriptionSummary,
  UserTemplateSummary,
} from "../types";
import { Icon } from "../components/Icon";
import { Menu } from "../components/Menu";
import { ActionModal } from "../components/ActionModal";
import { SubscriptionModal } from "../components/SubscriptionModal";
import { ErrorPanel, Loading, bytes, centi, relative } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { navigate, path, readUsersRoute, usersPath } from "../router";
import { userTableHintDetails } from "../hints";
import { num, t, tOr } from "../i18n";

const BATCH_BUTTONS: Array<{ id: string; icon: string; label: string }> = [
  { id: "subscriptions.batch_credit", icon: "wallet", label: "bulk.credit" },
  { id: "subscriptions.batch_debit", icon: "wallet", label: "bulk.debit" },
  { id: "subscriptions.batch_activate_quota", icon: "package-plus", label: "bulk.quota" },
  { id: "subscriptions.batch_activate_roaming", icon: "globe", label: "bulk.roaming" },
  { id: "subscriptions.batch_set_devices", icon: "devices", label: "bulk.devices" },
  { id: "subscriptions.batch_assign", icon: "link", label: "bulk.assign" },
  { id: "subscriptions.batch_unassign", icon: "unlink", label: "bulk.unassign" },
  { id: "subscriptions.batch_add_package", icon: "package-plus", label: "bulk.addPackage" },
  { id: "subscriptions.batch_revoke_package", icon: "x", label: "bulk.revokePackage" },
  { id: "subscriptions.batch_delete", icon: "trash", label: "bulk.delete" },
];

export function Subscriptions(props: { refresh: number; manifest: Manifest }) {
  const initialRoute = readUsersRoute();
  const [query, setQuery] = createSignal(initialRoute.query);
  const [limit, setLimit] = createSignal(50);
  const [items, setItems] = createSignal<SubscriptionSummary[]>([]);
  const [total, setTotal] = createSignal(0);
  const [nextCursor, setNextCursor] = createSignal<string | null>(null);
  const [cursor, setCursor] = createSignal<string | null>(initialRoute.cursor);
  const [stack, setStack] = createSignal<(string | null)[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [refreshing, setRefreshing] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [entering, setEntering] = createSignal<Set<number>>(new Set());
  const [leaving, setLeaving] = createSignal<Set<number>>(new Set());
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [selectedSubscription, setSelectedSubscription] = createSignal<number | null>(initialRoute.editId);
  let returnPath = usersPath({ query: initialRoute.query, cursor: initialRoute.cursor });
  let skipNextSearch = false;
  const [selected, setSelected] = createSignal<Set<number>>(new Set());
  let searchTimer: number | undefined;
  let refreshTimer: number | undefined;
  let leaveTimer: number | undefined;
  let requestSeq = 0;
  let lastRefreshAt = 0;
  let latestRows: SubscriptionSummary[] = [];
  const rowCache = new Map<number, SubscriptionSummary>();

  const createEmptyAction = () =>
    props.manifest.actions.find((action) => action.id === "subscriptions.create_empty");
  const createAction = () =>
    props.manifest.actions.find((action) => action.id === "subscriptions.create");
  const batchCreateAction = () =>
    props.manifest.actions.find((action) => action.id === "subscriptions.batch_create");
  const batchActions = () =>
    BATCH_BUTTONS.flatMap((button) => {
      const action = props.manifest.actions.find((candidate) => candidate.id === button.id);
      return action ? [{ ...button, action }] : [];
    });
  const allSelected = () =>
    items().length > 0 && items().every((item) => selected().has(item.subscription_id));
  const selectedCount = () => selected().size;

  function sameRow(a: SubscriptionSummary, b: SubscriptionSummary): boolean {
    return (
      a.control_version === b.control_version &&
      a.balance_centi === b.balance_centi &&
      a.active_quota_id === b.active_quota_id &&
      a.remaining_bytes === b.remaining_bytes &&
      a.packages === b.packages &&
      a.quotas === b.quotas &&
      a.last_event_at === b.last_event_at
    );
  }

  function applyPage(
    page: { subscriptions: SubscriptionSummary[]; next_cursor: string | null; total: number },
    replace = false,
  ) {
    const previous = replace ? [] : items();
    const previousById = new Map(previous.map((row) => [row.subscription_id, row]));
    const next = page.subscriptions.map((row) => {
      const cached = rowCache.get(row.subscription_id);
      if (cached && sameRow(cached, row)) return cached;
      rowCache.set(row.subscription_id, row);
      return row;
    });
    const nextById = new Map(next.map((row) => [row.subscription_id, row]));
    const nextIds = new Set(next.map((row) => row.subscription_id));
    latestRows = next;

    // Keep the identity cache bounded to the current page.
    for (const id of rowCache.keys()) {
      if (!nextIds.has(id)) rowCache.delete(id);
    }

    const enteringIds = new Set<number>();
    for (const row of next) {
      if (!previousById.has(row.subscription_id)) enteringIds.add(row.subscription_id);
    }

    const removed = previous.filter((row) => !nextIds.has(row.subscription_id));

    setEntering(enteringIds);
    setTotal(page.total);
    setNextCursor(page.next_cursor);

    // Drop selections for rows that no longer exist.
    setSelected((current) => {
      let changed = false;
      const kept = new Set<number>();
      for (const id of current) {
        if (nextIds.has(id)) kept.add(id);
        else changed = true;
      }
      return changed ? kept : current;
    });

    if (leaveTimer) {
      window.clearTimeout(leaveTimer);
      leaveTimer = undefined;
    }

    if (removed.length === 0) {
      setLeaving(new Set<number>());
      setItems(next);
      return;
    }

    // Keep removed rows in place while they fade out, then swap in the
    // authoritative order. New rows are appended until that swap.
    const display: SubscriptionSummary[] = [];
    const placed = new Set<number>();
    for (const row of previous) {
      const updated = nextById.get(row.subscription_id);
      if (updated) {
        display.push(updated);
        placed.add(row.subscription_id);
      } else {
        display.push(row);
      }
    }
    for (const row of next) {
      if (!placed.has(row.subscription_id)) display.push(row);
    }

    setLeaving(new Set(removed.map((row) => row.subscription_id)));
    setItems(display);
    leaveTimer = window.setTimeout(() => {
      leaveTimer = undefined;
      setLeaving(new Set<number>());
      setItems(latestRows);
    }, 180);
  }

  async function load(
    at: string | null,
    options: { reset?: boolean; silent?: boolean } = {},
  ) {
    const seq = ++requestSeq;
    if (options.reset) setSelected(new Set<number>());
    if (!options.silent) setRefreshing(true);
    if (items().length === 0 && !options.silent) setLoading(true);
    setError(null);
    setCursor(at);
    if (selectedSubscription() === null) {
      navigate(usersPath({ query: query(), cursor: at }), true, false);
    }
    try {
      const page = await listSubscriptions(query(), at, limit());
      if (seq !== requestSeq) return;
      applyPage(page, options.reset === true);
    } catch (cause) {
      if (seq !== requestSeq) return;
      setError(errorMessage(cause));
    } finally {
      if (seq === requestSeq) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }

  function scheduleRefresh() {
    if (refreshTimer) return;
    const wait = Math.max(300, 2000 - (Date.now() - lastRefreshAt));
    refreshTimer = window.setTimeout(() => {
      refreshTimer = undefined;
      lastRefreshAt = Date.now();
      void load(cursor(), { silent: true });
    }, wait);
  }

  onMount(() => void load(initialRoute.cursor, { reset: true }));

  createEffect(
    on(
      query,
      () => {
        if (skipNextSearch) {
          skipNextSearch = false;
          return;
        }
        if (searchTimer) window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(() => {
          setStack([]);
          void load(null, { reset: true });
        }, 280);
      },
      { defer: true },
    ),
  );

  createEffect(
    on(
      limit,
      () => {
        setStack([]);
        void load(null, { reset: true });
      },
      { defer: true },
    ),
  );

  createEffect(
    on(
      path,
      () => {
        const route = readUsersRoute();
        if (route.editId !== null) {
          if (selectedSubscription() !== route.editId) setSelectedSubscription(route.editId);
          return;
        }
        if (selectedSubscription() !== null) setSelectedSubscription(null);
        const queryChanged = route.query !== query();
        const cursorChanged = route.cursor !== cursor();
        if (!queryChanged && !cursorChanged) return;
        if (queryChanged) {
          skipNextSearch = true;
          setQuery(route.query);
        }
        setCursor(route.cursor);
        setStack([]);
        void load(route.cursor, { reset: true });
      },
      { defer: true },
    ),
  );

  createEffect(
    on(
      () => props.refresh,
      () => scheduleRefresh(),
      { defer: true },
    ),
  );

  onCleanup(() => {
    if (searchTimer) window.clearTimeout(searchTimer);
    if (refreshTimer) window.clearTimeout(refreshTimer);
    if (leaveTimer) window.clearTimeout(leaveTimer);
  });

  function openUser(id: number) {
    returnPath = usersPath({ query: query(), cursor: cursor() });
    setSelectedSubscription(id);
    navigate(usersPath({ editId: id }), false, false);
  }

  function closeUser() {
    setSelectedSubscription(null);
    navigate(returnPath, true, false);
  }

  function nextPage() {
    const next = nextCursor();
    if (!next) return;
    setStack((current) => [...current, cursor()]);
    void load(next, { reset: true });
  }

  function previousPage() {
    const history = stack();
    if (history.length === 0) return;
    const previous = history[history.length - 1];
    setStack(history.slice(0, -1));
    void load(previous, { reset: true });
  }

  function openAction(action: ActionSpec, values?: Record<string, unknown>) {
    setInitial(values);
    setSelectedAction(action);
  }

  function toggle(id: number) {
    const next = new Set(selected());
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  }

  function toggleAll() {
    const next = new Set(selected());
    if (allSelected()) {
      for (const item of items()) next.delete(item.subscription_id);
    } else {
      for (const item of items()) next.add(item.subscription_id);
    }
    setSelected(next);
  }

  function templateChoices(templates: UserTemplateSummary[]) {
    return templates
      .filter((template) => template.enabled)
      .sort(
        (left, right) =>
          left.name.localeCompare(right.name) ||
          left.quota_gb - right.quota_gb ||
          left.duration_h - right.duration_h,
      )
      .map((template) => {
        const quota =
          template.quota_gb > 0 ? `${template.quota_gb} GiB` : "Access only";
        const duration =
          template.duration_h > 0
            ? `${Math.round(template.duration_h / 24)}d`
            : "no expiry";
        return {
          value: template.template_id,
          label: `${template.name} · ${quota} · ${duration}`,
        };
      });
  }

  function openBatch(action: ActionSpec) {
    if (
      action.id === "subscriptions.batch_add_package" ||
      action.id === "subscriptions.batch_revoke_package"
    ) {
      void openBatchWithTemplate(action);
      return;
    }
    openAction(action, { subscriptions: [...selected()] });
  }

  async function openBatchWithTemplate(action: ActionSpec) {
    try {
      const response = await runAction<{ templates: UserTemplateSummary[] }>(
        "user_templates.list",
        {},
      );
      const choices = templateChoices(response.templates);
      if (choices.length === 0) {
        setError(t("bulk.noTemplates"));
        return;
      }
      const fields: Field[] = action.fields.map((field) =>
        field.name === "template_id"
          ? {
              ...field,
              type: "select",
              choices,
              default: choices[0]?.value ?? "",
            }
          : field,
      );
      openAction({ ...action, fields }, { subscriptions: [...selected()] });
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  async function openCreate() {
    const action = createAction();
    if (!action) return;
    try {
      const response = await runAction<{ templates: UserTemplateSummary[] }>(
        "user_templates.list",
        {},
      );
      const choices = templateChoices(response.templates);
      const fields: Field[] = action.fields
        .filter((field) =>
          ["name", "template_id", "balance_centi"].includes(field.name),
        )
        .map((field) =>
          field.name === "template_id"
            ? {
                ...field,
                type: "select",
                required: false,
                default: "",
                choices,
              }
            : field,
        );
      openAction({
        ...action,
        description:
          "Create a user and optionally issue a package from a user template.",
        fields,
      });
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  return (
    <div class="stack">
      <PageHeader
        title={t("subscriptions.title")}
        info={t("subscriptions.tableInfo")}
        details={userTableHintDetails()}
      >
        <Show when={createAction()}>
          {(action) => (
            <button class="primary" onClick={() => void openCreate()}>
              <Icon name="user-plus" size={16} />
              {tOr(`actions.${action().id}.title`, action().title)}
            </button>
          )}
        </Show>
        <Menu title={t("common.moreActions")}>
          <Show when={selectedCount() > 0}>
            <div class="menu-label">{t("bulk.title")} ({num(selectedCount())})</div>
            <For each={batchActions()}>
              {(button) => (
                <button class="menu-item" onClick={() => openBatch(button.action)}>
                  <Icon name={button.icon} size={15} />
                  {t(button.label)}
                </button>
              )}
            </For>
            <div class="menu-separator" />
            <button class="menu-item" onClick={() => setSelected(new Set<number>())}>
              <Icon name="x" size={15} /> {t("bulk.clear")}
            </button>
            <div class="menu-separator" />
          </Show>
          <button class="menu-item" onClick={toggleAll}>
            <Icon name="check" size={15} /> {t("common.selectAllPage")}
          </button>
          <Show when={batchCreateAction()}>
            {(action) => (
              <button class="menu-item" onClick={() => openAction(action())}>
                <Icon name="groups" size={15} />
                {t("bulk.create")}
              </button>
            )}
          </Show>
          <Show when={createEmptyAction()}>
            {(action) => (
              <button class="menu-item" onClick={() => openAction(action())}>
                <Icon name="user-plus" size={15} />
                {tOr(`actions.${action().id}.title`, action().title)}
              </button>
            )}
          </Show>
          <button class="menu-item" onClick={() => void load(cursor())}>
            <Icon name="refresh" size={15} /> {t("common.refresh")}
          </button>
        </Menu>
      </PageHeader>

      <section class="toolbar card">
        <label class="search-field">
          <Icon name="search" size={18} />
          <input
            type="search"
            aria-label={t("subscriptions.searchPlaceholder")}
            placeholder={t("subscriptions.searchPlaceholder")}
            value={query()}
            onInput={(event) => setQuery(event.currentTarget.value)}
          />
          <Show when={query()}>
            <button class="icon-button subtle" onClick={() => setQuery("")} aria-label={t("common.clearSearch")}>
              <Icon name="x" size={16} />
            </button>
          </Show>
        </label>
        <div class="toolbar-meta">
          <label class="page-size">
            <span>{t("common.pageSize")}</span>
            <select value={limit()} onChange={(event) => setLimit(Number(event.currentTarget.value))}>
              <For each={[25, 50, 100, 250, 500, 1000]}>
                {(size) => <option value={size}>{num(size)}</option>}
              </For>
            </select>
          </label>
          <span class="muted">
            {selectedCount() > 0
              ? t("bulk.selected", { count: num(selectedCount()) })
              : `${num(total())} ${t("common.total")}`}
          </span>
          <button
            class="icon-button"
            classList={{ refreshing: refreshing() }}
            onClick={() => void load(cursor())}
            aria-label={t("common.refresh")}
            title={t("common.refresh")}
          >
            <Icon name="refresh" size={17} />
          </button>
        </div>
      </section>

      <Show when={error() && items().length === 0}>
        <ErrorPanel message={error()!} retry={() => void load(cursor())} />
      </Show>

      <Show when={loading() && items().length === 0}>
        <Loading label={t("subscriptions.loading")} rows={6} />
      </Show>

      <Show when={error() && items().length > 0}>
        <div class="inline-error" role="alert">
          <Icon name="alert" size={16} /> {error()}
        </div>
      </Show>

      <Show when={items().length > 0}>
        <section class="table-card responsive-table">
          <p class="table-scroll-hint">
            <Icon name="arrow-right" class="directional" size={13} />
            {t("common.scrollTable")}
          </p>
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th class="select-col sticky-check">
                    <input
                      type="checkbox"
                      checked={allSelected()}
                      onChange={toggleAll}
                      aria-label={t("common.selectAll")}
                    />
                  </th>
                  <th class="sticky-identity">{t("subscriptions.colSubscription")}</th>
                  <th class="numeric">{t("subscriptions.colBalance")}</th>
                  <th>{t("subscriptions.colActiveQuota")}</th>
                  <th class="numeric">{t("subscriptions.colRemaining")}</th>
                  <th class="numeric">{t("subscriptions.colPackages")}</th>
                  <th class="numeric">{t("subscriptions.colQuotas")}</th>
                  <th>{t("subscriptions.colLastEvent")}</th>
                  <th>{t("subscriptions.colLastUsage")}</th>
                </tr>
              </thead>
              <tbody>
                <For each={items()}>
                  {(item) => (
                    <tr
                      class="clickable"
                      classList={{
                        selected: selected().has(item.subscription_id),
                        "row-enter": entering().has(item.subscription_id),
                        "row-leave": leaving().has(item.subscription_id),
                      }}
                      tabIndex={0}
                      onClick={() => openUser(item.subscription_id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          openUser(item.subscription_id);
                        }
                      }}
                    >
                        <td class="select-col sticky-check" onClick={(event) => event.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={selected().has(item.subscription_id)}
                            onChange={() => toggle(item.subscription_id)}
                            aria-label={t("common.selectRow")}
                          />
                        </td>
                        <td class="sticky-identity">
                          <span class="cell-with-icon user-cell">
                            <span class="cell-icon"><Icon name="users" size={15} /></span>
                            <span class="user-cell-copy">
                              <span class="mono strong">#{item.subscription_id}</span>
                              <Show when={item.name}>
                                <span class="user-cell-name">{item.name}</span>
                              </Show>
                            </span>
                          </span>
                        </td>
                        <td class="numeric" data-label={t("subscriptions.colBalance")}>{centi(item.balance_centi)}</td>
                        <td data-label={t("subscriptions.colActiveQuota")}>
                          {item.active_quota_id === null ? (
                            <span class="muted">—</span>
                          ) : (
                            <span class="cell-with-icon">
                              <span class="cell-icon"><Icon name="package" size={14} /></span>
                              <span class="mono">#{item.active_quota_id}</span>
                            </span>
                          )}
                        </td>
                        <td
                          class="numeric"
                          data-label={t("subscriptions.colRemaining")}
                          classList={{
                            "negative-value":
                              (item.net_remaining_bytes ?? item.remaining_bytes) < 0,
                          }}
                        >
                          {bytes(item.net_remaining_bytes ?? item.remaining_bytes)}
                        </td>
                        <td class="numeric" data-label={t("subscriptions.colPackages")}>{num(item.packages)}</td>
                        <td class="numeric" data-label={t("subscriptions.colQuotas")}>{num(item.quotas)}</td>
                        <td data-label={t("subscriptions.colLastEvent")}>{relative(item.last_event_at)}</td>
                        <td data-label={t("subscriptions.colLastUsage")}>
                          {item.last_usage_at ? relative(item.last_usage_at) : "—"}
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
            <div class="pagination">
              <button class="secondary" disabled={stack().length === 0} onClick={previousPage}>
                <Icon name="chevron-left" class="directional" size={16} /> {t("common.previous")}
              </button>
              <span class="muted">{t("common.page")} {num(stack().length + 1)}</span>
              <button class="secondary" disabled={!nextCursor()} onClick={nextPage}>
                {t("common.next")} <Icon name="chevron-right" class="directional" size={16} />
              </button>
            </div>
          </section>
      </Show>

      <Show when={!loading() && !error() && items().length === 0}>
        <div class="empty-state">
          <div class="empty-icon"><Icon name="users" size={28} /></div>
          <h3>{query() ? t("subscriptions.emptySearchTitle") : t("subscriptions.emptyTitle")}</h3>
          <p>{query() ? t("subscriptions.emptySearchBody") : t("subscriptions.emptyBody")}</p>
        </div>
      </Show>

      <Show when={selectedAction()}>
        {(action) => (
          <ActionModal
            action={action()}
            initial={initial()}
            hideFields={action().id.startsWith("subscriptions.batch_") ? ["subscriptions"] : []}
            onClose={() => setSelectedAction(null)}
            onExecuted={() => {
              setSelected(new Set<number>());
              if (
                action().id === "subscriptions.create" ||
                action().id === "subscriptions.batch_create"
              ) {
                setStack([]);
                setQuery("");
                void load(null, { reset: true });
              } else {
                void load(cursor(), { silent: true });
              }
            }}
          />
        )}
      </Show>

      <Show when={selectedSubscription()}>
        {(id) => (
          <SubscriptionModal
            id={id()}
            refresh={props.refresh}
            manifest={props.manifest}
            onClose={closeUser}
            onExecuted={() => void load(cursor(), { silent: true })}
          />
        )}
      </Show>
    </div>
  );
}
