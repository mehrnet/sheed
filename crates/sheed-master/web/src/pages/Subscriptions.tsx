import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { errorMessage, listSubscriptions } from "../api";
import { navigate } from "../router";
import type { ActionSpec, SubscriptionSummary } from "../types";
import { Icon } from "../components/Icon";
import { ErrorPanel, Loading, bytes, centi, relative } from "../components/ui";

export function Subscriptions(props: { refresh: number; actions: ActionSpec[] }) {
  const [query, setQuery] = createSignal("");
  const [items, setItems] = createSignal<SubscriptionSummary[]>([]);
  const [total, setTotal] = createSignal(0);
  const [nextCursor, setNextCursor] = createSignal<string | null>(null);
  const [cursor, setCursor] = createSignal<string | null>(null);
  const [stack, setStack] = createSignal<(string | null)[]>([]);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  let searchTimer: number | undefined;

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

  return (
    <div class="stack">
      <section class="page-head">
        <div>
          <div class="eyebrow"><Icon name="users" size={14} /> Ledger</div>
          <h1>Subscriptions</h1>
          <p class="muted">Search by subscription id, page through the ledger, and open an exact snapshot.</p>
        </div>
        <details class="action-menu">
          <summary><Icon name="plus" size={16} /> Actions</summary>
          <div class="action-menu-list">
            <For each={props.actions}>
              {(action) => (
                <button onClick={() => navigate(`/actions/${action.id}`)}>
                  <span>{action.title}</span>
                  <Icon name="chevron-right" size={14} />
                </button>
              )}
            </For>
          </div>
        </details>
      </section>

      <section class="toolbar card">
        <label class="search-field">
          <Icon name="search" size={18} />
          <input
            type="search"
            placeholder="Search subscription id…"
            value={query()}
            onInput={(event) => setQuery(event.currentTarget.value)}
          />
          <Show when={query()}>
            <button class="icon-button subtle" onClick={() => setQuery("")} aria-label="Clear search">
              <Icon name="x" size={16} />
            </button>
          </Show>
        </label>
        <div class="toolbar-meta">
          <span class="muted">{total().toLocaleString()} total</span>
          <button class="icon-button" onClick={() => void load(cursor())} aria-label="Refresh" title="Refresh">
            <Icon name="refresh" size={17} />
          </button>
        </div>
      </section>

      <Show when={error()}>
        <ErrorPanel message={error()!} retry={() => void load(cursor())} />
      </Show>

      <Show when={loading()}>
        <Loading label="Loading subscriptions" rows={6} />
      </Show>

      <Show when={!loading() && !error()}>
        <Show
          when={items().length > 0}
          fallback={
            <div class="empty-state">
              <div class="empty-icon"><Icon name="users" size={28} /></div>
              <h3>{query() ? "No matching subscriptions" : "No subscriptions yet"}</h3>
              <p>{query() ? "Try a different id." : "Create one from the Actions menu, then credit it."}</p>
            </div>
          }
        >
          <section class="table-card">
            <div class="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Subscription</th>
                    <th class="numeric">Balance</th>
                    <th>Active package</th>
                    <th class="numeric">Remaining</th>
                    <th class="numeric">Packages</th>
                    <th>Last event</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={items()}>
                    {(item) => (
                      <tr
                        class="clickable"
                        tabIndex={0}
                        onClick={() => navigate(`/subscriptions/${item.subscription_id}`)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            navigate(`/subscriptions/${item.subscription_id}`);
                          }
                        }}
                      >
                        <td><span class="mono strong">#{item.subscription_id}</span></td>
                        <td class="numeric">{centi(item.balance_centi)}</td>
                        <td>{item.active_package_id === null ? <span class="muted">—</span> : <span class="mono">#{item.active_package_id}</span>}</td>
                        <td class="numeric">{bytes(item.remaining_bytes)}</td>
                        <td class="numeric">{item.packages}</td>
                        <td>{relative(item.last_event_at)}</td>
                        <td class="row-action"><Icon name="chevron-right" size={16} /></td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
            <div class="pagination">
              <button class="secondary" disabled={stack().length === 0} onClick={previousPage}>
                <Icon name="chevron-left" size={16} /> Previous
              </button>
              <span class="muted">Page {stack().length + 1}</span>
              <button class="secondary" disabled={!nextCursor()} onClick={nextPage}>
                Next <Icon name="chevron-right" size={16} />
              </button>
            </div>
          </section>
        </Show>
      </Show>
    </div>
  );
}
