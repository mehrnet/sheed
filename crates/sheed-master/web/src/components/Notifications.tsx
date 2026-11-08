import { createEffect, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { Portal } from "solid-js/web";
import { errorMessage, runAction } from "../api";
import type {
  JournalEntry,
  Manifest,
  Notification,
  NotificationHook,
  NotificationPage,
} from "../types";
import { Icon } from "./Icon";
import { JsonView } from "./JsonView";
import { LogModal } from "./LogModal";
import { ErrorPanel, relative } from "./ui";
import { dateTime, t, tOr } from "../i18n";
import { isTopModal, modalDepth, newModalId, registerModal } from "../modalStack";
import { showToast } from "../toast";

const BELL_LIMIT = 100;
const PAGE_SIZE = 25;

function canWrite(manifest: Manifest): boolean {
  return manifest.principal.permissions.some(
    (permission) => permission === "*" || permission === "system.write",
  );
}

function kindLabel(kind: string): string {
  if (kind.startsWith("alert.")) {
    const rule = kind.slice("alert.".length);
    return tOr(`notifications.alert.${rule}`, rule.replace(/_/g, " "));
  }
  return tOr(`notifications.kind.${kind}`, kind.replace(/[._]/g, " "));
}

function severityLabel(severity: string): string {
  return tOr(`notifications.severity.${severity}`, severity);
}

export function NotificationBell(props: { manifest: Manifest; refresh: number }) {
  const [open, setOpen] = createSignal(false);
  const [items, setItems] = createSignal<Notification[]>([]);
  const [unread, setUnread] = createSignal(0);
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [detail, setDetail] = createSignal<Notification | null>(null);
  const [showAll, setShowAll] = createSignal(false);
  const [showHooks, setShowHooks] = createSignal(false);
  let root: HTMLDivElement | undefined;
  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    try {
      const response = await runAction<NotificationPage>("notifications.list", {
        scope: "all",
        limit: BELL_LIMIT,
      });
      setItems(response.notifications);
      setUnread(response.unread);
      setError(null);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      inFlight = false;
      setLoading(false);
    }
  }

  function applyRead(notification: Notification) {
    if (notification.read_at) return;
    setItems((current) =>
      current.map((item) =>
        item.notification_id === notification.notification_id
          ? { ...item, read_at: Math.floor(Date.now() / 1000) }
          : item,
      ),
    );
    setUnread((value) => Math.max(0, value - 1));
    void runAction("notifications.read", {
      notification_id: notification.notification_id,
    }).catch(() => void load());
  }

  function openNotification(notification: Notification) {
    applyRead(notification);
    setOpen(false);
    setDetail(notification);
  }

  function onDocumentClick(event: MouseEvent) {
    if (open() && root && !root.contains(event.target as Node)) setOpen(false);
  }
  function onKeyDown(event: KeyboardEvent) {
    if (event.key === "Escape") setOpen(false);
  }

  onMount(() => {
    document.addEventListener("click", onDocumentClick);
    document.addEventListener("keydown", onKeyDown);
    void load();
    const timer = window.setInterval(() => {
      if (!document.hidden) void load();
    }, 30_000);
    onCleanup(() => {
      document.removeEventListener("click", onDocumentClick);
      document.removeEventListener("keydown", onKeyDown);
      window.clearInterval(timer);
    });
  });

  createEffect(
    on(
      () => props.refresh,
      () => void load(),
      { defer: true },
    ),
  );

  async function markAllRead() {
    try {
      await runAction("notifications.read_all", {});
      setItems((current) =>
        current.map((item) =>
          item.read_at ? item : { ...item, read_at: Math.floor(Date.now() / 1000) },
        ),
      );
      setUnread(0);
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  return (
    <div class="notification-bell" ref={root}>
      <button
        class={`icon-button bell-trigger ${open() ? "active" : ""}`}
        onClick={() => setOpen((value) => !value)}
        aria-haspopup="menu"
        aria-expanded={open()}
        aria-label={t("notifications.title")}
        title={t("notifications.title")}
      >
        <Icon name="bell" size={19} />
        <Show when={unread() > 0}>
          <span class="bell-badge">{unread() > 99 ? "99+" : unread()}</span>
        </Show>
      </button>

      <Show when={open()}>
        <div class="notification-dropdown" role="menu">
          <header class="notification-dropdown-head">
            <div>
              <strong>{t("notifications.title")}</strong>
              <span class="muted">
                {unread() > 0
                  ? t("notifications.unreadCount", { count: String(unread()) })
                  : t("notifications.allRead")}
              </span>
            </div>
            <div class="notification-head-actions">
              <Show when={unread() > 0}>
                <button class="link-button" onClick={() => void markAllRead()}>
                  {t("notifications.markAllRead")}
                </button>
              </Show>
              <button class="link-button" onClick={() => { setOpen(false); setShowAll(true); }}>
                {t("notifications.viewAll")}
              </button>
            </div>
          </header>

          <div class="notification-list">
            <Show when={error()}>
              <ErrorPanel message={error()!} retry={() => void load()} />
            </Show>
            <Show when={!error() && !loading() && items().length === 0}>
              <div class="notification-empty">
                <Icon name="bell" size={24} />
                <p>{t("notifications.empty")}</p>
              </div>
            </Show>
            <For each={items()}>
              {(notification) => (
                <NotificationRow
                  notification={notification}
                  onOpen={() => openNotification(notification)}
                  onView={() => openNotification(notification)}
                />
              )}
            </For>
          </div>

          <footer class="notification-dropdown-foot">
            <button class="link-button" onClick={() => { setOpen(false); setShowAll(true); }}>
              {t("notifications.viewAll")}
            </button>
          </footer>
        </div>
      </Show>

      <Show when={detail()}>
        {(notification) => (
          <NotificationDetail
            notification={notification()}
            manifest={props.manifest}
            onClose={() => setDetail(null)}
            onChanged={() => void load()}
          />
        )}
      </Show>

      <Show when={showAll()}>
        <NotificationsModal
          manifest={props.manifest}
          onClose={() => { setShowAll(false); void load(); }}
          onChanged={() => void load()}
          onHooks={() => setShowHooks(true)}
        />
      </Show>

      <Show when={showHooks()}>
        <NotificationHooksModal
          manifest={props.manifest}
          onClose={() => setShowHooks(false)}
        />
      </Show>
    </div>
  );
}

function NotificationRow(props: {
  notification: Notification;
  onOpen: () => void;
  onView: () => void;
}) {
  return (
    <div
      class={`notification-row ${props.notification.read_at ? "" : "unread"} ${props.notification.severity}`}
      onClick={props.onOpen}
      role="menuitem"
    >
      <span class={`notification-dot ${props.notification.severity}`} />
      <div class="notification-copy">
        <div class="notification-title">{props.notification.title}</div>
        <div class="notification-meta">
          <span>{kindLabel(props.notification.kind)}</span>
          <span class="dot-sep">·</span>
          <span>{relative(props.notification.created_at)}</span>
          <Show when={props.notification.acknowledged_at}>
            <span class="notification-ack-tag">
              <Icon name="check" size={11} /> {t("notifications.acknowledged")}
            </span>
          </Show>
        </div>
      </div>
      <button
        class="icon-button notification-eye"
        onClick={(event) => {
          event.stopPropagation();
          props.onView();
        }}
        aria-label={t("notifications.view")}
        title={t("notifications.view")}
      >
        <Icon name="eye" size={15} />
      </button>
    </div>
  );
}

function NotificationDetail(props: {
  notification: Notification;
  manifest: Manifest;
  onClose: () => void;
  onChanged: () => void;
}) {
  const id = newModalId("notification");
  const [current, setCurrent] = createSignal(props.notification);
  const [logEntry, setLogEntry] = createSignal<JournalEntry | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id) && !logEntry()) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
  });

  async function acknowledge() {
    setBusy(true);
    try {
      await runAction("notifications.ack", {
        notification_id: current().notification_id,
      });
      setCurrent((value) => ({
        ...value,
        read_at: value.read_at ?? Math.floor(Date.now() / 1000),
        acknowledged_at: Math.floor(Date.now() / 1000),
      }));
      props.onChanged();
      showToast(t("notifications.acknowledgedToast"), { duration: 2_500 });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  async function openLog() {
    const sourceId = current().source_id;
    if (!sourceId) return;
    const entryId = Number(sourceId);
    if (!Number.isInteger(entryId) || entryId <= 0) return;
    setBusy(true);
    try {
      const response = await runAction<{ entry: JournalEntry }>("journal.get", {
        id: entryId,
      });
      setLogEntry(response.entry);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Portal>
    <>
      <div
        class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
        onClick={(event) => {
          if (event.target === event.currentTarget) props.onClose();
        }}
      >
        <div
          class="modal detail-modal notification-modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby="notification-detail-title"
        >
          <header class="modal-bar">
            <span class={`modal-bar-icon notification-severity ${current().severity}`}>
              <Icon name={current().severity === "error" ? "alert" : current().severity === "warn" ? "alert" : "info"} size={22} />
            </span>
            <div class="modal-bar-copy">
              <h2 id="notification-detail-title">{current().title}</h2>
              <p>
                {kindLabel(current().kind)}
                <span class="dot-sep">·</span>
                {dateTime(current().created_at)}
              </p>
            </div>
            <div class="modal-bar-actions">
              <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
                <Icon name="x" size={18} />
              </button>
            </div>
          </header>

          <div class="notification-detail-body">
            <Show when={error()}>
              <ErrorPanel message={error()!} retry={() => setError(null)} />
            </Show>
            <div class="notification-detail-meta">
              <span class={`log-status ${current().severity === "error" ? "failure" : current().severity}`}>
                {severityLabel(current().severity)}
              </span>
              <span class="muted">{t(`notifications.scope.${current().scope}`)}</span>
              <Show when={current().subscription_id}>
                <span class="mono">#{current().subscription_id}</span>
              </Show>
              <Show when={current().read_at}>
                <span class="muted">{t("notifications.read")}</span>
              </Show>
              <Show when={current().acknowledged_at}>
                <span class="notification-ack-tag">
                  <Icon name="check" size={12} /> {t("notifications.acknowledged")}
                </span>
              </Show>
            </div>
            <Show when={current().body}>
              <p class="notification-detail-text">{current().body}</p>
            </Show>
            <Show when={current().context}>
              <JsonView value={current().context} label={t("notifications.context")} />
            </Show>
          </div>

          <footer class="notification-detail-foot">
            <Show when={current().source === "journal" && current().source_id}>
              <button class="secondary compact" disabled={busy()} onClick={() => void openLog()}>
                <Icon name="receipt" size={15} /> {t("notifications.viewLog")}
              </button>
            </Show>
            <div class="notification-detail-spacer" />
            <Show when={!current().acknowledged_at}>
              <button class="primary compact" disabled={busy()} onClick={() => void acknowledge()}>
                <Icon name="check" size={15} /> {t("notifications.ack")}
              </button>
            </Show>
            <button class="secondary compact" onClick={props.onClose}>
              {t("common.close")}
            </button>
          </footer>
        </div>
      </div>

      <Show when={logEntry()}>
        {(entry) => (
          <LogModal
            entry={entry()}
            manifest={props.manifest}
            onClose={() => setLogEntry(null)}
            onReplayed={() => void openLog()}
          />
        )}
      </Show>
    </>
    </Portal>
  );
}

function NotificationsModal(props: {
  manifest: Manifest;
  onClose: () => void;
  onChanged: () => void;
  onHooks: () => void;
}) {
  const id = newModalId("notifications");
  const [items, setItems] = createSignal<Notification[]>([]);
  const [unread, setUnread] = createSignal(0);
  const [scope, setScope] = createSignal("all");
  const [unreadOnly, setUnreadOnly] = createSignal(false);
  const [kind, setKind] = createSignal("");
  const [severity, setSeverity] = createSignal("all");
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [history, setHistory] = createSignal<(number | null)[]>([null]);
  const [page, setPage] = createSignal(0);
  const [hasMore, setHasMore] = createSignal(false);
  const [detail, setDetail] = createSignal<Notification | null>(null);
  let inFlight = false;

  async function load() {
    if (inFlight) return;
    inFlight = true;
    setLoading(true);
    setError(null);
    try {
      const cursor = history()[page()] ?? undefined;
      const response = await runAction<NotificationPage>("notifications.list", {
        scope: scope(),
        unread: unreadOnly() || undefined,
        kind: kind().trim() || undefined,
        severity: severity() === "all" ? undefined : severity(),
        limit: PAGE_SIZE,
        ...(cursor ? { cursor } : {}),
      });
      setItems(response.notifications);
      setUnread(response.unread);
      setHasMore(Boolean(response.next_cursor));
      if (response.next_cursor) {
        setHistory((current) => {
          const next = current.slice(0, page() + 1);
          next[page() + 1] = response.next_cursor;
          return next;
        });
      }
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      inFlight = false;
      setLoading(false);
    }
  }

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id) && !detail()) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
    void load();
  });

  createEffect(
    on(
      () => [scope(), unreadOnly(), severity()],
      () => {
        setPage(0);
        setHistory([null]);
        void load();
      },
      { defer: true },
    ),
  );

  function applyRead(notification: Notification) {
    if (notification.read_at) return;
    setItems((current) =>
      current.map((item) =>
        item.notification_id === notification.notification_id
          ? { ...item, read_at: Math.floor(Date.now() / 1000) }
          : item,
      ),
    );
    setUnread((value) => Math.max(0, value - 1));
    void runAction("notifications.read", {
      notification_id: notification.notification_id,
    }).catch(() => void load());
  }

  async function acknowledge(notification: Notification) {
    try {
      await runAction("notifications.ack", {
        notification_id: notification.notification_id,
      });
      applyRead(notification);
      setItems((current) =>
        current.map((item) =>
          item.notification_id === notification.notification_id
            ? {
                ...item,
                read_at: item.read_at ?? Math.floor(Date.now() / 1000),
                acknowledged_at: Math.floor(Date.now() / 1000),
              }
            : item,
        ),
      );
      props.onChanged();
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  async function markAllRead() {
    try {
      await runAction("notifications.read_all", {});
      setUnread(0);
      props.onChanged();
      await load();
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  function openDetail(notification: Notification) {
    applyRead(notification);
    setDetail(notification);
  }

  return (
    <Portal>
    <>
      <div
        class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
        onClick={(event) => {
          if (event.target === event.currentTarget) props.onClose();
        }}
      >
        <div
          class="modal detail-modal notifications-modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby="notifications-title"
        >
          <header class="modal-bar">
            <span class="modal-bar-icon"><Icon name="bell" size={22} /></span>
            <div class="modal-bar-copy">
              <h2 id="notifications-title">{t("notifications.title")}</h2>
              <p>
                {unread() > 0
                  ? t("notifications.unreadCount", { count: String(unread()) })
                  : t("notifications.allRead")}
              </p>
            </div>
            <div class="modal-bar-actions">
              <Show when={unread() > 0}>
                <button class="secondary compact" onClick={() => void markAllRead()}>
                  {t("notifications.markAllRead")}
                </button>
              </Show>
              <Show when={canWrite(props.manifest)}>
                <button class="secondary compact" onClick={props.onHooks}>
                  <Icon name="link" size={15} /> {t("notifications.hooks")}
                </button>
              </Show>
              <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
                <Icon name="x" size={18} />
              </button>
            </div>
          </header>

          <section class="notifications-filters">
            <label class="page-size">
              <Icon name="filter" size={14} />
              {t("notifications.scopeLabel")}
              <select value={scope()} onChange={(event) => setScope(event.currentTarget.value)}>
                <option value="all">{t("notifications.scope.all")}</option>
                <option value="panel">{t("notifications.scope.panel")}</option>
                <option value="subscription">{t("notifications.scope.subscription")}</option>
              </select>
            </label>
            <label class="page-size">
              <Icon name="alert" size={14} />
              {t("notifications.severityLabel")}
              <select value={severity()} onChange={(event) => setSeverity(event.currentTarget.value)}>
                <option value="all">{t("notifications.allSeverities")}</option>
                <option value="info">{t("notifications.severity.info")}</option>
                <option value="warn">{t("notifications.severity.warn")}</option>
                <option value="error">{t("notifications.severity.error")}</option>
              </select>
            </label>
            <label class="page-size">
              <Icon name="list" size={14} />
              {t("notifications.kindLabel")}
              <input
                class="filter-input"
                value={kind()}
                placeholder={t("notifications.kindPlaceholder")}
                onInput={(event) => setKind(event.currentTarget.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    setPage(0);
                    setHistory([null]);
                    void load();
                  }
                }}
              />
            </label>
            <label class="page-size">
              <input
                type="checkbox"
                checked={unreadOnly()}
                onChange={(event) => setUnreadOnly(event.currentTarget.checked)}
              />
              {t("notifications.unreadOnly")}
            </label>
          </section>

          <Show when={error()}>
            <ErrorPanel message={error()!} retry={() => void load()} />
          </Show>

          <div class="notifications-modal-list">
            <Show when={!loading() && !error() && items().length === 0}>
              <div class="notification-empty">
                <Icon name="bell" size={24} />
                <p>{t("notifications.empty")}</p>
              </div>
            </Show>
            <Show when={loading()}>
              <div class="notification-empty">
                <span class="spinner" />
                <p>{t("notifications.loading")}</p>
              </div>
            </Show>
            <For each={items()}>
              {(notification) => (
                <div
                  class={`notification-row ${notification.read_at ? "" : "unread"} ${notification.severity}`}
                  onClick={() => openDetail(notification)}
                >
                  <span class={`notification-dot ${notification.severity}`} />
                  <div class="notification-copy">
                    <div class="notification-title">{notification.title}</div>
                    <div class="notification-meta">
                      <span>{kindLabel(notification.kind)}</span>
                      <span class="dot-sep">·</span>
                      <span>{dateTime(notification.created_at)}</span>
                      <Show when={notification.subscription_id}>
                        <span class="dot-sep">·</span>
                        <span class="mono">#{notification.subscription_id}</span>
                      </Show>
                      <Show when={notification.acknowledged_at}>
                        <span class="notification-ack-tag">
                          <Icon name="check" size={11} /> {t("notifications.acknowledged")}
                        </span>
                      </Show>
                    </div>
                  </div>
                  <div class="notification-row-actions">
                    <Show when={!notification.acknowledged_at}>
                      <button
                        class="icon-button"
                        onClick={() => void acknowledge(notification)}
                        aria-label={t("notifications.ack")}
                        title={t("notifications.ack")}
                      >
                        <Icon name="check" size={16} />
                      </button>
                    </Show>
                    <button
                      class="icon-button"
                      onClick={() => openDetail(notification)}
                      aria-label={t("notifications.view")}
                      title={t("notifications.view")}
                    >
                      <Icon name="eye" size={16} />
                    </button>
                  </div>
                </div>
              )}
            </For>
          </div>

          <footer class="notifications-modal-foot">
            <button
              class="secondary compact"
              disabled={page() === 0}
              onClick={() => {
                setPage((value) => Math.max(0, value - 1));
                void load();
              }}
            >
              <Icon name="chevron-left" size={15} /> {t("notifications.prev")}
            </button>
            <span class="muted">{t("notifications.page", { page: String(page() + 1) })}</span>
            <button
              class="secondary compact"
              disabled={!hasMore()}
              onClick={() => {
                setPage((value) => value + 1);
                void load();
              }}
            >
              {t("notifications.next")} <Icon name="chevron-right" size={15} />
            </button>
          </footer>
        </div>
      </div>

      <Show when={detail()}>
        {(notification) => (
          <NotificationDetail
            notification={notification()}
            manifest={props.manifest}
            onClose={() => setDetail(null)}
            onChanged={() => {
              props.onChanged();
              void load();
            }}
          />
        )}
      </Show>
    </>
    </Portal>
  );
}

function NotificationHooksModal(props: { manifest: Manifest; onClose: () => void }) {
  const id = newModalId("notification-hooks");
  const [hooks, setHooks] = createSignal<NotificationHook[]>([]);
  const [scope, setScope] = createSignal("all");
  const [kind, setKind] = createSignal("");
  const [url, setUrl] = createSignal("");
  const [secret, setSecret] = createSignal("");
  const [error, setError] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  async function load() {
    try {
      const response = await runAction<{ hooks: NotificationHook[] }>("notifications.hooks", {
        limit: 500,
      });
      setHooks(response.hooks);
      setError(null);
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  onMount(() => {
    const unregister = registerModal(id);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && isTopModal(id)) props.onClose();
    };
    document.addEventListener("keydown", onKey);
    onCleanup(() => {
      document.removeEventListener("keydown", onKey);
      unregister();
    });
    void load();
  });

  async function create() {
    if (!url().trim()) return;
    setBusy(true);
    try {
      await runAction("notifications.hook.create", {
        scope: scope(),
        kind: kind().trim() || undefined,
        url: url().trim(),
        secret: secret().trim() || undefined,
      });
      setUrl("");
      setKind("");
      setSecret("");
      await load();
      showToast(t("notifications.hookCreated"), { duration: 2_500 });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  async function remove(hook: NotificationHook) {
    try {
      await runAction("notifications.hook.delete", { hook_id: hook.hook_id });
      await load();
    } catch (cause) {
      setError(errorMessage(cause));
    }
  }

  return (
    <Portal>
    <div
      class={`modal-backdrop action-backdrop modal-depth-${Math.min(modalDepth(id), 8)}`}
      onClick={(event) => {
        if (event.target === event.currentTarget) props.onClose();
      }}
    >
      <div class="modal detail-modal notifications-modal" role="dialog" aria-modal="true">
        <header class="modal-bar">
          <span class="modal-bar-icon"><Icon name="link" size={22} /></span>
          <div class="modal-bar-copy">
            <h2>{t("notifications.hooks")}</h2>
            <p>{t("notifications.hooksSubtitle")}</p>
          </div>
          <div class="modal-bar-actions">
            <button class="icon-button" onClick={props.onClose} aria-label={t("common.close")}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </header>

        <Show when={error()}>
          <ErrorPanel message={error()!} retry={() => setError(null)} />
        </Show>

        <section class="notification-hook-form">
          <label class="page-size">
            {t("notifications.scopeLabel")}
            <select value={scope()} onChange={(event) => setScope(event.currentTarget.value)}>
              <option value="all">{t("notifications.scope.all")}</option>
              <option value="panel">{t("notifications.scope.panel")}</option>
              <option value="subscription">{t("notifications.scope.subscription")}</option>
            </select>
          </label>
          <label class="page-size">
            {t("notifications.kindLabel")}
            <input
              class="filter-input"
              value={kind()}
              placeholder={t("notifications.hookKindPlaceholder")}
              onInput={(event) => setKind(event.currentTarget.value)}
            />
          </label>
          <label class="page-size notification-hook-url">
            {t("notifications.hookUrl")}
            <input
              class="filter-input"
              value={url()}
              placeholder="https://example.com/hooks/sheed"
              onInput={(event) => setUrl(event.currentTarget.value)}
            />
          </label>
          <label class="page-size">
            {t("notifications.hookSecret")}
            <input
              class="filter-input"
              type="password"
              value={secret()}
              onInput={(event) => setSecret(event.currentTarget.value)}
            />
          </label>
          <button class="primary compact" disabled={busy()} onClick={() => void create()}>
            <Icon name="plus" size={15} /> {t("notifications.hookAdd")}
          </button>
        </section>

        <div class="notifications-modal-list">
          <Show when={hooks().length === 0}>
            <div class="notification-empty">
              <Icon name="link" size={24} />
              <p>{t("notifications.hooksEmpty")}</p>
            </div>
          </Show>
          <For each={hooks()}>
            {(hook) => (
              <div class="notification-hook-row">
                <div class="notification-copy">
                  <div class="notification-title mono">{hook.url}</div>
                  <div class="notification-meta">
                    <span>{tOr(`notifications.scope.${hook.scope}`, hook.scope)}</span>
                    <span class="dot-sep">·</span>
                    <span>{hook.kind ?? t("notifications.allKinds")}</span>
                    <Show when={hook.has_secret}>
                      <span class="dot-sep">·</span>
                      <span>{t("notifications.signed")}</span>
                    </Show>
                  </div>
                </div>
                <button
                  class="icon-button danger-hover"
                  onClick={() => void remove(hook)}
                  aria-label={t("common.delete")}
                  title={t("common.delete")}
                >
                  <Icon name="x" size={16} />
                </button>
              </div>
            )}
          </For>
        </div>
      </div>
    </div>
    </Portal>
  );
}
