import { createEffect, createSignal, onCleanup, onMount, Show, Switch, Match } from "solid-js";
import { ApiError, errorMessage, fetchManifest, getToken, setToken, setupStatus } from "./api";
import { initRouter, matchRoute, path } from "./router";
import { RealtimeClient, type RealtimeMode } from "./realtime";
import type { Manifest } from "./types";
import { Shell } from "./components/Shell";
import { Icon } from "./components/Icon";
import { Overview } from "./pages/Overview";
import { Subscriptions } from "./pages/Subscriptions";
import { SubscriptionDetail } from "./pages/SubscriptionDetail";
import { ActionPage } from "./pages/ActionPage";
import { Category, NotFound } from "./pages/Category";
import { Login } from "./pages/Login";
import { NoOwner } from "./pages/NoOwner";
import { t, tOr } from "./i18n";

type View = "boot" | "no-owner" | "login" | "app" | "fatal";

export default function App() {
  const [view, setView] = createSignal<View>("boot");
  const [manifest, setManifest] = createSignal<Manifest | null>(null);
  const [bootError, setBootError] = createSignal<string | null>(null);
  const [mode, setMode] = createSignal<RealtimeMode>("connecting");
  const [refreshTick, setRefreshTick] = createSignal(0);
  const [toast, setToast] = createSignal<string | null>(null);
  let toastTimer: number | undefined;

  async function loadManifest() {
    const loaded = await fetchManifest();
    setManifest(loaded);
    setView("app");
  }

  function logout() {
    setToken(null);
    setManifest(null);
    setView("login");
  }

  function acceptEvent() {
    setRefreshTick((value) => value + 1);
    setToast(t("app.updated"));
    if (toastTimer) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => setToast(null), 1200);
  }

  onMount(() => {
    const stopRouter = initRouter();
    onCleanup(stopRouter);
    void (async () => {
      try {
        const setup = await setupStatus();
        if (setup.needs_setup) {
          setView("no-owner");
          return;
        }
        if (!getToken()) {
          setView("login");
          return;
        }
        try {
          await loadManifest();
        } catch (cause) {
          if (cause instanceof ApiError && cause.status === 401) {
            setToken(null);
            setView("login");
            return;
          }
          setBootError(errorMessage(cause));
          setView("fatal");
        }
      } catch (cause) {
        setBootError(errorMessage(cause));
        setView("fatal");
      }
    })();
  });

  createEffect(() => {
    if (view() !== "app" || !manifest()) return;
    const client = new RealtimeClient({
      onEvent: acceptEvent,
      onStatus: setMode,
      onAuthError: logout,
    });
    client.start();
    onCleanup(() => client.stop());
  });

  const route = () => matchRoute(path());
  const title = () => {
    const current = route();
    if (current.name === "overview") return t("nav.overview");
    if (current.name === "subscriptions") return t("nav.subscriptions");
    if (current.name === "subscription") return `${t("subscription.title")} #${current.params.id}`;
    if (current.name === "action") {
      const action = manifest()?.actions.find((candidate) => candidate.id === current.params.id);
      return action ? tOr(`actions.${action.id}.title`, action.title) : t("action.eyebrow");
    }
    if (current.name === "category") {
      const item = manifest()?.navigation.find((candidate) => candidate.id === current.params.category);
      return item ? tOr(`nav.${item.id}`, item.label) : t("app.notFound");
    }
    return t("app.notFound");
  };

  const subscriptionActions = () =>
    manifest()?.actions.filter((action) => action.category === "subscriptions") ?? [];

  return (
    <>
      <Switch>
        <Match when={view() === "boot"}>
          <div class="boot-screen">
            <div class="brand large">
              <span class="brand-mark"><Icon name="shield" size={24} /></span>
              <span class="brand-name">sheed</span>
            </div>
            <div class="spinner large" />
          </div>
        </Match>

        <Match when={view() === "no-owner"}>
          <NoOwner />
        </Match>

        <Match when={view() === "login"}>
          <Login onAuthenticated={loadManifest} />
        </Match>

        <Match when={view() === "fatal"}>
          <div class="auth-wrap">
            <div class="auth-card">
              <div class="brand large">
                <span class="brand-mark"><Icon name="shield" size={24} /></span>
                <span class="brand-name">sheed</span>
              </div>
              <h1>{t("auth.cannotReach")}</h1>
              <p class="muted">{bootError()}</p>
              <button class="primary" onClick={() => window.location.reload()}>
                <Icon name="refresh" size={16} /> {t("common.retry")}
              </button>
            </div>
          </div>
        </Match>

        <Match when={view() === "app" && manifest()}>
          {(loaded) => (
            <Shell
              manifest={loaded()}
              mode={mode()}
              title={title()}
              subtitle={t(`role.${loaded().principal.role}`)}
              onLogout={logout}
            >
              <Switch fallback={<NotFound />}>
                <Match when={route().name === "overview"}>
                  <Overview refresh={refreshTick()} />
                </Match>
                <Match when={route().name === "subscriptions"}>
                  <Subscriptions refresh={refreshTick()} actions={subscriptionActions()} />
                </Match>
                <Match when={route().name === "subscription"}>
                  <SubscriptionDetail id={route().params.id} refresh={refreshTick()} />
                </Match>
                <Match when={route().name === "action"}>
                  <ActionPage
                    actionId={route().params.id}
                    manifest={loaded()}
                    onExecuted={() => acceptEvent()}
                  />
                </Match>
                <Match when={route().name === "category"}>
                  <Switch
                    fallback={<Category category={route().params.category} manifest={loaded()} />}
                  >
                    <Match when={route().params.category === "overview"}>
                      <Overview refresh={refreshTick()} />
                    </Match>
                    <Match when={route().params.category === "subscriptions"}>
                      <Subscriptions refresh={refreshTick()} actions={subscriptionActions()} />
                    </Match>
                  </Switch>
                </Match>
              </Switch>
            </Shell>
          )}
        </Match>
      </Switch>

      <Show when={toast()}>
        <div class="toast"><Icon name="check" size={15} /> {toast()}</div>
      </Show>
    </>
  );
}

