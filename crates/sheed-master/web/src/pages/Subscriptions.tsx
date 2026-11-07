import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, listSubscriptions } from "../api";
import type { ActionSpec, Manifest, SubscriptionSummary } from "../types";
import { Icon } from "../components/Icon";
import { ActionLauncher, launcherActions } from "../components/ActionLauncher";
import { ActionModal } from "../components/ActionModal";
import { SubscriptionModal } from "../components/SubscriptionModal";
import { ErrorPanel, Loading, bytes, centi, relative } from "../components/ui";
import { num, t } from "../i18n";

export function Subscriptions(props: { refresh: number; manifest: Manifest }) {
  const [query, setQuery] = createSignal("");
  const [items, setItems] = createSignal<SubscriptionSummary[]>([]);
  const [total, setTotal] = createSignal(0);
  const [nextCursor, setNextCursor] = createSignal<string | null>(null);
  const [cursor, setCursor] = createSignal<string | null>(null);
  const [stack, setStack] = createSignal<(string | null)[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [selectedAction, setSelectedAction] = createSignal<ActionSpec | null>(null);
  const [initial, setInitial] = createSignal<Record<string, unknown> | undefined>();
  const [selectedSubscription, setSelectedSubscription] = createSignal<number | null>(null);
  let searchTimer: number | undefined;

  const actions = () => launcherActions(props.manifest, "subscriptions");

  async function load(at: string | null) {
    setLoading(true);
    setError(null);
    setItems([]);
    setNextCursor(null);
    setCursor(at);
    try {
      const page = await listSubscriptions(query(), at);
      setItems(page.subscriptions);
      setTotal(page.total);
      setNextCursor(page.next_cursor);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }

  onMount(() => void load(null));

  createEffect(
    on(
      query,
      () => {
        if (searchTimer) window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(() => {
          setStack([]);
          void load(null);
        }, 280);
      },
      { defer: true },
    ),
  );

  createEffect(
    on(
      () => props.refresh,
      () => void load(cursor()),
      { defer: true },
    ),
  );

  onCleanup(() => {
    if (searchTimer) window.clearTimeout(searchTimer);
  });

  function nextPage() {
    const next = nextCursor();
    if (!next) return;
    setStack((current) => [...current, cursor()]);
    void load(next);
  }

  function previousPage() {
    const history = stack();
    if (history.length === 0) return;
    const previous = history[history.length - 1];
    setStack(history.slice(0, -1));
    void load(previous);
  }

  function openAction(action: ActionSpec, values?: Record<string, unknown>) {
    setInitial(values);
    setSelectedAction(action);
  }

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="users" size={14} /> {t("subscriptions.eyebrow")}</div>
          <h1>{t("subscriptions.title")}</h1>
          <p class="muted">{t("subscriptions.subtitle")}</p>
        </div>
        <span class="count-pill">{num(total())} {t("common.total")}</span>
      </section>

      <ActionLauncher actions={actions()} onSelect={(action) => openAction(action)} />

      <section class="toolbar card">
        <label class="search-field">
          <Icon name="search" size={18} />
          <input
            type="search"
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
          <span class="muted">{num(total())} {t("common.total")}</span>
          <button class="icon-button" onClick={() => void load(cursor())} aria-label={t("common.refresh")} title={t("common.refresh")}>
            <Icon name="refresh" size={17} />
          </button>
        </div>
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load(cursor())} />
      </Show>

      <Show when={loading()}>
        <Loading label={t("subscriptions.loading")} rows={6} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={items().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="users" size={28} /></div>
              <h3>{query() ? t("subscriptions.emptySearchTitle") : t("subscriptions.emptyTitle")}</h3>
              <p>{query() ? t("subscriptions.emptySearchBody") : t("subscriptions.emptyBody")}</p>
            </div>
          }
        >
          <section class="table-card">
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("subscriptions.colSubscription")}</th>
                    <th class="numeric">{t("subscriptions.colBalance")}</th>
                    <th>{t("subscriptions.colActivePackage")}</th>
                    <th class="numeric">{t("subscriptions.colRemaining")}</th>
                    <th class="numeric">{t("subscriptions.colPackages")}</th>
                    <th>{t("subscriptions.colLastEvent")}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={items()}>
                    {(item) => (
                      <tr
                        class="clickable"
                        tabIndex={0}
                        onClick={() => setSelectedSubscription(item.subscription_id)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            setSelectedSubscription(item.subscription_id);
                          }
                        }}
                      >
                        <td>
                          <span class="cell-with-icon">
                            <span class="cell-icon"><Icon name="users" size={15} /></span>
                            <span class="mono strong">#{item.subscription_id}</span>
                          </span>
                        </td>
                        <td class="numeric">{centi(item.balance_centi)}</td>
                        <td>
                          {item.active_package_id === null ? (
                            <span class="muted">—</span>
                          ) : (
                            <span class="cell-with-icon">
                              <span class="cell-icon"><Icon name="package" size={14} /></span>
                              <span class="mono">#{item.active_package_id}</span>
                            </span>
                          )}
                        </td>
                        <td class="numeric">{bytes(item.remaining_bytes)}</td>
                        <td class="numeric">{num(item.packages)}</td>
                        <td>{relative(item.last_event_at)}</td>
                        <td class="row-action"><Icon name="eye" size={16} /></td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
            <div class="pagination">
              <button class="secondary" disabled={stack().length === 0} onClick={previousPage}>
                <Icon name="chevron-left" size={16} /> {t("common.previous")}
              </button>
              <span class="muted">{t("common.page")} {num(stack().length + 1)}</span>
              <button class="secondary" disabled={!nextCursor()} onClick={nextPage}>
                {t("common.next")} <Icon name="chevron-right" size={16} />
              </button>
            </div>
          </section>
        </Show>
      </Show>

      <Show when={selectedAction()}>
        {(action) => (
          <ActionModal
            action={action()}
            initial={initial()}
            onClose={() => setSelectedAction(null)}
            onExecuted={() => void load(cursor())}
          />
        )}
      </Show>

      <Show when={selectedSubscription()}>
        {(id) => (
          <SubscriptionModal
            id={id()}
            refresh={props.refresh}
            onClose={() => setSelectedSubscription(null)}
          />
        )}
      </Show>
    </div>
  );
}
